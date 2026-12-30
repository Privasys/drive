package api

// The export a person downloads of everything in their Drive
// (POST /v1/tenants/{t}/exports), readable or protected by a password, and
// how an archive that failed half-way ends.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"

	"github.com/Privasys/drive/service/internal/aeszip"
	"github.com/Privasys/drive/service/internal/crypto"
	"github.com/Privasys/drive/service/internal/export"
)

type exportRequest struct {
	// Mode is "plaintext" (the default) or "encrypted".
	Mode export.Mode `json:"mode"`
	// Password protects an encrypted export. It is used for this answer and
	// kept nowhere: not stored, not logged, not in the activity.
	Password string `json:"password"`
	// Obsidian rewrites markdown drive:// citations to relative links so
	// the export opens as an Obsidian vault, graph included (§8.7).
	Obsidian bool `json:"obsidian"`
}

// check settles the mode and refuses what cannot be honoured. Nothing falls
// back to a readable export: somebody who asked for protection must not get a
// file without it.
func (q *exportRequest) check() error {
	switch q.Mode {
	case "":
		q.Mode = export.ModePlaintext
	case export.ModePlaintext, export.ModeEncrypted:
	case "ciphertext":
		return errors.New(`the "ciphertext" export is gone: it never held the files. Use "encrypted" with a password`)
	default:
		return errors.New(`mode must be "plaintext" or "encrypted"`)
	}
	if q.Mode == export.ModeEncrypted {
		return aeszip.CheckPassword(q.Password)
	}
	if q.Password != "" {
		return errors.New(`a password needs mode "encrypted"`)
	}
	return nil
}

// handleExport answers a signed-in person only. The password and the files are
// safe on the way because of that: the runtime removes every credential from a
// request the gateway could read ("public"), so a signed-in one always ended
// its TLS or its sealed session inside the enclave. Never open this route to a
// caller without a session unless it checks X-Privasys-Transport itself.
func (s *Server) handleExport(w http.ResponseWriter, r *http.Request, p *Principal) {
	tenantID := r.PathValue("tenantID")
	if !p.IsUser() || !s.canRead(r.Context(), tenantID, p.Sub) ||
		s.subtreeHidesFrom(r.Context(), p, tenantID, "") {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var req exportRequest
	// An empty body is the default export.
	if err := readJSON(r, &req); err != nil {
		http.Error(w, "the request is not valid JSON", http.StatusBadRequest)
		return
	}
	if err := req.check(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	mek, err := s.tenantMEK(r.Context(), tenantID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	dek, err := crypto.DeriveDEK(mek, tenantID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	bk, err := s.backendFor(r.Context(), tenantID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	filename := "drive-export.zip"
	if req.Mode == export.ModeEncrypted {
		filename = "drive-export-encrypted.zip"
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Cache-Control", "no-store")

	out := &countingWriter{w: w}
	var tm export.TopManifest
	if req.Mode == export.ModeEncrypted {
		tm, err = export.WriteEncryptedZip(r.Context(), s.Store, bk, dek, tenantID, req.Password, req.Obsidian, out)
	} else {
		tm, err = export.WriteZip(r.Context(), s.Store, bk, dek, tenantID, req.Obsidian, out)
	}
	detail := fmt.Sprintf("mode=%s entries=%d bytes=%d complete=%t", req.Mode, len(tm.Entries), out.n, err == nil)
	// Recorded even when the person has gone away: what was sent, was sent.
	if aerr := s.Store.AppendAudit(context.WithoutCancel(r.Context()), tenantID, "drive_exported", p.Sub, detail); aerr != nil {
		log.Printf("export: record activity: %v", aerr)
	}
	if err != nil {
		abortArchive("export", err)
	}
}

// abortArchive ends an answer whose archive could not be completed. The
// status is long gone, so the connection is broken instead: the person sees a
// failed download, never a short file that passes for a whole one.
func abortArchive(what string, err error) {
	log.Printf("%s: archive not completed: %v", what, err)
	panic(http.ErrAbortHandler)
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}
