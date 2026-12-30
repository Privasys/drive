// Package export builds the ZIP a person downloads of everything in their
// Drive: the current version of every file under its plain path, and a
// manifest.json, written last, describing the tree (types, sizes, Merkle
// roots, dates). Older versions, shares, links, permissions, settings and
// activity are not in it.
//
// It is streamed: a 100 GB export does not buffer in RAM. A ZIP that failed
// half-way is left without its directory, so no tool opens it as if it were
// whole.
//
// WriteEncryptedZip puts that ZIP, as one entry, inside a password-protected
// one (package aeszip) that ordinary tools open.
package export

import (
	"archive/zip"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Privasys/drive/service/internal/aeszip"
	"github.com/Privasys/drive/service/internal/manifest"
	"github.com/Privasys/drive/service/internal/objectstore"
	"github.com/Privasys/drive/service/internal/store"
)

// Mode selects the export flavour.
type Mode string

const (
	ModePlaintext Mode = "plaintext"
	ModeEncrypted Mode = "encrypted"
)

// EntryDescriptor is one row in the top-level manifest.json.
type EntryDescriptor struct {
	Path       string    `json:"path"`
	Kind       string    `json:"kind"`
	MimeHint   string    `json:"mime_hint,omitempty"`
	PlainSize  int64     `json:"size_bytes"`
	MerkleRoot string    `json:"merkle_root_hex,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// TopManifest is the canonical descriptor written at the root of every
// export ZIP. It is deterministic for a given tenant snapshot so that
// two exports of the same tree byte-compare equal in the descriptor.
type TopManifest struct {
	TenantID    string            `json:"tenant_id"`
	Mode        Mode              `json:"mode"`
	GeneratedAt time.Time         `json:"generated_at"`
	Entries     []EntryDescriptor `json:"entries"`
}

// WriteZip writes a complete export of tenantID into out. dek is the
// per-tenant DEK. After an error the ZIP is left incomplete on purpose, and
// the caller must not let the answer end as if it were whole. When obsidian
// is true, markdown files are rewritten so
// drive:// citations gain a relative-path markdown link alongside them,
// and the vault opens directly in Obsidian with a working graph
// ([[wikilinks]] already resolve by name). See §8.7.
func WriteZip(
	ctx context.Context,
	st *store.Store,
	backend objectstore.Backend,
	dek []byte,
	tenantID string,
	obsidian bool,
	out io.Writer,
) (TopManifest, error) {
	zw := zip.NewWriter(out)

	tree, err := walk(ctx, st, tenantID, "", "")
	if err != nil {
		return TopManifest{}, err
	}
	sort.Slice(tree, func(i, j int) bool { return tree[i].FullPath < tree[j].FullPath })

	// node-id → export path, for rewriting drive:// citations to
	// relative markdown links (Obsidian export).
	pathByID := map[string]string{}
	for _, e := range tree {
		pathByID[e.Node.ID] = e.FullPath
	}

	tm := TopManifest{TenantID: tenantID, Mode: ModePlaintext, GeneratedAt: time.Now().UTC()}
	for _, entry := range tree {
		desc := EntryDescriptor{
			Path:      entry.FullPath,
			Kind:      string(entry.Node.Kind),
			MimeHint:  entry.Node.MimeHint,
			PlainSize: entry.Node.PlainSize,
			CreatedAt: entry.Node.CreatedAt,
			UpdatedAt: entry.Node.UpdatedAt,
		}
		if len(entry.Node.MerkleRoot) > 0 {
			desc.MerkleRoot = hex.EncodeToString(entry.Node.MerkleRoot)
		}
		tm.Entries = append(tm.Entries, desc)

		if entry.Node.Kind != store.NodeFile {
			continue
		}
		if err := writePlainEntry(ctx, zw, backend, dek, tenantID, entry, obsidian, pathByID); err != nil {
			return TopManifest{}, err
		}
	}

	manBytes, _ := json.MarshalIndent(tm, "", "  ")
	w, err := zw.Create("manifest.json")
	if err != nil {
		return TopManifest{}, err
	}
	if _, err := w.Write(manBytes); err != nil {
		return TopManifest{}, err
	}
	return tm, zw.Close()
}

// encryptedEntry is the one name an encrypted export shows.
const encryptedEntry = "drive-export.zip"

// WriteEncryptedZip writes the export of WriteZip inside a ZIP protected by
// password. Only the inner ZIP's size and the date show without it.
func WriteEncryptedZip(ctx context.Context, st *store.Store, backend objectstore.Backend, dek []byte,
	tenantID, password string, obsidian bool, out io.Writer) (TopManifest, error) {
	enc, err := aeszip.NewWriter(out, encryptedEntry, password, time.Now())
	if err != nil {
		return TopManifest{}, err
	}
	tm, err := WriteZip(ctx, st, backend, dek, tenantID, obsidian, enc)
	if err != nil {
		return TopManifest{}, err
	}
	return tm, enc.Close()
}

type entry struct {
	Node     *store.Node
	FullPath string
}

func walk(ctx context.Context, st *store.Store, tenantID, parentID, basePath string) ([]entry, error) {
	kids, err := st.ListChildren(ctx, tenantID, parentID)
	if err != nil {
		return nil, err
	}
	var out []entry
	for _, k := range kids {
		full := path.Join(basePath, k.Name)
		out = append(out, entry{Node: k, FullPath: full})
		if k.Kind == store.NodeFolder {
			sub, err := walk(ctx, st, tenantID, k.ID, full)
			if err != nil {
				return nil, err
			}
			out = append(out, sub...)
		}
	}
	return out, nil
}

func writePlainEntry(ctx context.Context, zw *zip.Writer, backend objectstore.Backend, dek []byte, tenantID string, e entry, obsidian bool, pathByID map[string]string) error {
	_, rc, err := manifest.Read(ctx, backend, dek, tenantID, manifest.ObjectID(e.Node.ManifestRef, e.Node.ID), e.Node.WrappedCEK)
	if err != nil {
		return fmt.Errorf("export: read node %s: %w", e.Node.ID, err)
	}
	defer rc.Close()
	w, err := zw.Create(path.Join("files", e.FullPath))
	if err != nil {
		return err
	}
	if obsidian && isMarkdownName(e.Node.Name) {
		body, rerr := io.ReadAll(io.LimitReader(rc, 32<<20))
		if rerr != nil {
			return rerr
		}
		_, err = w.Write(rewriteObsidianLinks(body, e.FullPath, pathByID))
		return err
	}
	if _, err := io.Copy(w, rc); err != nil {
		return err
	}
	return nil
}

var exportDriveLinkRe = regexp.MustCompile(`drive://([a-zA-Z0-9-]+)(#[a-f0-9]*)?`)

func isMarkdownName(name string) bool {
	l := strings.ToLower(name)
	return strings.HasSuffix(l, ".md") || strings.HasSuffix(l, ".markdown")
}

// rewriteObsidianLinks appends a relative-path markdown link after each
// drive:// citation whose target is in the export, so the vault's graph
// works in Obsidian. Unknown targets are left untouched. [[wikilinks]]
// already resolve by name in Obsidian and are not rewritten.
func rewriteObsidianLinks(body []byte, fromPath string, pathByID map[string]string) []byte {
	fromDir := path.Dir(fromPath)
	return exportDriveLinkRe.ReplaceAllFunc(body, func(m []byte) []byte {
		sub := exportDriveLinkRe.FindSubmatch(m)
		target, ok := pathByID[string(sub[1])]
		if !ok {
			return m // unknown node: leave the drive:// anchor as-is
		}
		rel, err := filepath.Rel(fromDir, target)
		if err != nil {
			rel = target
		}
		rel = filepath.ToSlash(rel)
		return append(append([]byte(nil), m...), []byte(" ([open]("+rel+"))")...)
	})
}
