package api

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/drive/service/internal/config"
	"github.com/Privasys/drive/service/internal/crypto"
	"github.com/Privasys/drive/service/internal/manifest"
	"github.com/Privasys/drive/service/internal/search"
	"github.com/Privasys/drive/service/internal/store"
)

// Semantic-index wiring: the drive is its own RAG store. Files index by
// default; a folder marked non-searchable excludes its subtree, an
// explicit index=false at upload excludes one file, and non-text types
// skip. The indexer runs in-process; embeddings go to pgvector rows in
// the same DB as the node index, anchored to a deterministic section
// tree for provenance.

var (
	indexerOnce sync.Once
	indexerRef  *search.Indexer
)

// StartIndexer starts the background indexer's worker and retry sweep at
// boot. Without this, the sweep only starts on the first post-boot upload
// (Enqueue), and a restarted deployment with a backlog but no new uploads
// never drains its queue. No-op without pgvector (SQLite dev, CI).
func (s *Server) StartIndexer() {
	if !s.Store.VectorOK {
		return
	}
	s.retryFailedOncePerBuild()
	s.indexer().Start()
}

// retryFailedOncePerBuild gives every file the index marked failed one more
// attempt, the first time a given build boots.
//
// A failure is often this code's own rather than the file's. Chunks used to be
// cut by byte offset, so one could start inside a curly quote; Postgres refused
// the batch and the file was marked failed for good, because the retry sweep
// only re-enqueues pending files. A new build is exactly when such a failure
// may now succeed, and once per build bounds what a file that genuinely cannot
// be indexed costs: one attempt per release, not one per restart.
func (s *Server) retryFailedOncePerBuild() {
	if s.Version == "" {
		return // an unversioned build would retry on every boot
	}
	marker := filepath.Join(s.StateDir, "index-failed-retried")
	if b, err := os.ReadFile(marker); err == nil && strings.TrimSpace(string(b)) == s.Version {
		return
	}
	n, err := s.Store.RequeueFailedIndex(context.Background())
	if err != nil {
		log.Printf("search: requeue failed files: %v", err)
		return
	}
	if n > 0 {
		log.Printf("search: build %s retries %d file(s) an earlier build failed to index", s.Version, n)
	}
	if err := os.WriteFile(marker, []byte(s.Version), 0o600); err != nil {
		log.Printf("search: record failed-file retry: %v", err)
	}
}

// indexer lazily builds the singleton background indexer. The embedder
// resolves from the CURRENT config on every run, so configure changes
// (fleet endpoint) apply without a restart.
func (s *Server) indexer() *search.Indexer {
	indexerOnce.Do(func() {
		var conv search.Converter
		if c := search.NewSidecarConverter(os.Getenv("DRIVE_DOCLING_SOCKET")); c != nil {
			conv = c
		}
		indexerRef = &search.Indexer{
			Ops:        indexOps{s.Store},
			Content:    s.indexContent,
			Embedder:   s.activeEmbedder,
			Convert:    conv,
			Summariser: s.activeSummariser,
			Payer:      s.indexPayer,
			SummariseOnIngest: func() bool {
				cfg := s.CurrentConfig()
				return cfg != nil && cfg.SummariseOnIngest
			},
		}
	})
	return indexerRef
}

// activeEmbedder resolves the embedding backend per §8.4: the
// configured fleet model when one exists (its failures park files
// pending — the lexical space never pollutes a configured deployment),
// the lexical space only until then. With a dependency pin configured
// the fleet client dials RA-TLS and verifies the peer against the pin;
// if the pinned client could not be armed, calls fail rather than
// falling back to an unpinned dial.
func (s *Server) activeEmbedder() search.Embedder {
	cfg := s.CurrentConfig()
	if cfg == nil || cfg.EmbeddingsBaseURL == "" {
		return search.LocalEmbedder{}
	}
	model := cfg.EmbeddingsModel
	if model == "" {
		model = "qwen3-embedding-0.6b"
	}
	return &search.FleetEmbedder{
		BaseURL: cfg.EmbeddingsBaseURL, Model: model, APIKey: cfg.EmbeddingsAPIKey,
		Client: s.payingFleetClient(cfg),
	}
}

// pinnedFleetClient returns the client every fleet call must use: the
// measurement-pinned RA-TLS dialler when a dependency is configured (or
// a transport that refuses everything when that pin could not be armed),
// nil for an off-platform endpoint (plain HTTPS).
func (s *Server) pinnedFleetClient(cfg *config.Config) *http.Client {
	if cfg.EmbeddingsDependency == "" {
		return nil
	}
	if hc := s.fleetClient(); hc != nil {
		return hc
	}
	return &http.Client{Transport: unarmedPinTransport{}}
}

// payingFleetClient is pinnedFleetClient with a payer on every call.
func (s *Server) payingFleetClient(cfg *config.Config) *http.Client {
	hc := http.Client{Timeout: 120 * time.Second}
	if pinned := s.pinnedFleetClient(cfg); pinned != nil {
		hc = *pinned
	}
	hc.Transport = payerTransport{base: hc.Transport}
	return &hc
}

// activeReranker resolves the §8.4 rerank leg: nil unless a rerank model
// is configured beside the fleet endpoint. Same host, same pin.
func (s *Server) activeReranker() *search.FleetReranker {
	cfg := s.CurrentConfig()
	if cfg == nil || cfg.EmbeddingsBaseURL == "" || cfg.RerankModel == "" {
		return nil
	}
	return &search.FleetReranker{
		BaseURL: cfg.EmbeddingsBaseURL, Model: cfg.RerankModel, APIKey: cfg.EmbeddingsAPIKey,
		Client: s.payingFleetClient(cfg),
	}
}

// activeSummariser resolves the §8.5 summariser over the fleet chat
// model; nil when no chat model is configured.
func (s *Server) activeSummariser() search.Summariser {
	fc := s.activeChat()
	if fc == nil {
		return nil
	}
	return &search.FleetSummariser{Chat: fc}
}

// unarmedPinTransport refuses every request: a configured dependency
// pin that could not be armed must never degrade to a plain dial.
type unarmedPinTransport struct{}

func (unarmedPinTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("embeddings dependency pin configured but not armed (no platform identity); refusing unpinned dial")
}

// activeChat resolves the fleet chat client for digests/summaries
// (§8.7). It rides the same fleet host + attested pin as embeddings;
// nil when no chat model is configured (generation is unavailable).
func (s *Server) activeChat() *search.FleetChat {
	cfg := s.CurrentConfig()
	if cfg == nil || cfg.EmbeddingsBaseURL == "" || cfg.ChatModel == "" {
		return nil
	}
	return &search.FleetChat{
		BaseURL: cfg.EmbeddingsBaseURL, Model: cfg.ChatModel, APIKey: cfg.EmbeddingsAPIKey,
		Client: s.payingFleetClient(cfg),
	}
}

// indexOps adapts the store to the search.Ops interface.
type indexOps struct{ st *store.Store }

func (o indexOps) SetIndexStatus(ctx context.Context, tenantID, nodeID, status string) error {
	return o.st.SetIndexStatus(ctx, tenantID, nodeID, status)
}

func (o indexOps) SetIndexProgress(ctx context.Context, tenantID, nodeID string, done, total int) error {
	return o.st.SetIndexProgress(ctx, tenantID, nodeID, done, total)
}

func (o indexOps) ResetStaleProcessing(ctx context.Context) (int64, error) {
	return o.st.ResetStaleProcessing(ctx)
}

func (o indexOps) HasNoIndexAncestor(ctx context.Context, tenantID, nodeID string) (bool, error) {
	return o.st.HasNoIndexAncestor(ctx, tenantID, nodeID)
}

func (o indexOps) ReplaceSections(ctx context.Context, tenantID, nodeID string, secs []search.SectionSpec) ([]int64, error) {
	converted := make([]store.SectionInput, len(secs))
	for i, sec := range secs {
		converted[i] = store.SectionInput{
			ParentIdx: sec.ParentIdx, Title: sec.Title, Depth: sec.Depth,
			CharStart: sec.CharStart, CharEnd: sec.CharEnd,
		}
	}
	return o.st.ReplaceSections(ctx, tenantID, nodeID, converted)
}

func (o indexOps) ReplaceEmbeddings(ctx context.Context, tenantID, nodeID, space string, rows []search.EmbeddingRowInput) error {
	converted := make([]store.EmbeddingRow, len(rows))
	for i, r := range rows {
		converted[i] = store.EmbeddingRow{
			SectionID: r.SectionID, ChunkIndex: r.ChunkIndex, Content: r.Content,
			CharStart: r.CharStart, CharEnd: r.CharEnd, Vector: r.Vector,
		}
	}
	return o.st.ReplaceEmbeddings(ctx, tenantID, nodeID, space, converted)
}

func (o indexOps) HasNoSummariseAncestor(ctx context.Context, tenantID, nodeID string) (bool, error) {
	return o.st.HasNoSummariseAncestor(ctx, tenantID, nodeID)
}

func (o indexOps) SetSectionSummaries(ctx context.Context, tenantID, nodeID string, byID map[int64]string, model string) error {
	return o.st.SetSectionSummaries(ctx, tenantID, nodeID, byID, model)
}

func (o indexOps) ListPendingIndex(ctx context.Context, limit int) ([][3]string, error) {
	return o.st.ListPendingIndex(ctx, limit)
}

func (o indexOps) SaveConversion(ctx context.Context, tenantID, nodeID, converter, text string) error {
	return o.st.SaveConversion(ctx, tenantID, nodeID, converter, text)
}

// ReplaceLinks resolves extracted links (wikilinks against Memory/,
// citations verbatim) and stores them for the graph (§8.7).
func (o indexOps) ReplaceLinks(ctx context.Context, tenantID, nodeID string, raws []search.RawLink) error {
	links := make([]store.NodeLink, 0, len(raws))
	for _, r := range raws {
		l := store.NodeLink{
			FromNode: nodeID, FromSection: r.FromSection, Kind: store.LinkKind(r.Kind),
		}
		switch r.Kind {
		case "citation":
			l.ToNode = r.ToNode // a node id the digest cited
			l.ToSection = r.ToSection
			l.ToName = r.ToNode
		case "wikilink":
			l.ToName = r.ToName
			l.ToNode = o.st.ResolveMemoryName(ctx, tenantID, r.ToName) // "" = dangling
		default:
			continue
		}
		links = append(links, l)
	}
	return o.st.ReplaceNodeLinks(ctx, tenantID, nodeID, links)
}

// indexContent is the indexer's internal plaintext reader (same
// decrypt path as a download, no principal — it reads only what the
// tenant stored).
func (s *Server) indexContent(ctx context.Context, tenantID, nodeID string) (io.ReadCloser, error) {
	n, err := s.Store.GetNode(ctx, tenantID, nodeID)
	if err != nil {
		return nil, err
	}
	if n.Kind != store.NodeFile || n.WrappedCEK == nil {
		return nil, errors.New("not an indexable file")
	}
	mek, err := s.tenantMEK(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	dek, err := crypto.DeriveDEK(mek, tenantID)
	if err != nil {
		return nil, err
	}
	bk, err := s.backendFor(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	_, rc, err := manifest.Read(ctx, bk, dek, tenantID, contentObjectID(n), n.WrappedCEK)
	return rc, err
}

// scheduleIndexing sets the initial status and enqueues a fresh file.
// noIndex marks the file excluded (the explicit upload flag).
func (s *Server) scheduleIndexing(ctx context.Context, n *store.Node, noIndex bool) {
	if noIndex {
		_ = s.Store.SetNoIndex(ctx, n.TenantID, n.ID, true)
		_ = s.Store.SetIndexStatus(ctx, n.TenantID, n.ID, store.IndexSkipped)
		return
	}
	// Without pgvector (SQLite dev, CI) the pipeline is unavailable:
	// leave the status empty rather than promising an index.
	if !s.Store.VectorOK {
		return
	}
	_ = s.Store.SetIndexStatus(ctx, n.TenantID, n.ID, store.IndexPending)
	s.indexer().Enqueue(n.TenantID, n.ID, n.Name, n.MimeHint)
}

// --- Folder / file searchability toggle --------------------------------

type setIndexingRequest struct {
	Enabled bool `json:"enabled"`
}

// handleSetIndexing marks a node (typically a folder) searchable or
// non-searchable. Excluding a folder covers its whole subtree for
// future uploads; existing embeddings under it are dropped for files
// directly excluded (folder-wide retro-purge is a follow-up).
func (s *Server) handleSetIndexing(w http.ResponseWriter, r *http.Request, p *Principal) {
	tenantID := r.PathValue("tenantID")
	nodeID := r.PathValue("nodeID")
	if !p.IsUser() || !s.canWrite(r.Context(), tenantID, p.Sub) ||
		!s.aclAllows(r.Context(), tenantID, nodeID, p.Sub) {
		httpError(w, http.StatusForbidden, errors.New("forbidden"))
		return
	}
	var req setIndexingRequest
	if err := readJSON(r, &req); err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	n, err := s.Store.GetNode(r.Context(), tenantID, nodeID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if err := s.Store.SetNoIndex(r.Context(), tenantID, nodeID, !req.Enabled); err != nil {
		writeStoreError(w, err)
		return
	}
	if n.Kind == store.NodeFile {
		if req.Enabled {
			s.scheduleIndexing(r.Context(), n, false)
		} else {
			_ = s.Store.SetIndexStatus(r.Context(), tenantID, nodeID, store.IndexSkipped)
			if s.Store.VectorOK {
				_ = s.Store.ReplaceEmbeddings(r.Context(), tenantID, nodeID, s.activeEmbedder().Space(), nil)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"node_id": nodeID, "indexing": req.Enabled})
}

// handleSetSummaries opts a node (typically a folder, inherited by its
// subtree) out of §8.5 section summaries, or back in. Summaries are
// produced at index time, so re-enabling takes effect at the next
// (re)index of the files below.
func (s *Server) handleSetSummaries(w http.ResponseWriter, r *http.Request, p *Principal) {
	tenantID := r.PathValue("tenantID")
	nodeID := r.PathValue("nodeID")
	if !p.IsUser() || !s.canWrite(r.Context(), tenantID, p.Sub) ||
		!s.aclAllows(r.Context(), tenantID, nodeID, p.Sub) {
		httpError(w, http.StatusForbidden, errors.New("forbidden"))
		return
	}
	var req setIndexingRequest
	if err := readJSON(r, &req); err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	if err := s.Store.SetNoSummaries(r.Context(), tenantID, nodeID, !req.Enabled); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"node_id": nodeID, "summaries": req.Enabled})
}

// --- Semantic search ----------------------------------------------------

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request, p *Principal) {
	tenantID := r.PathValue("tenantID")
	if !p.IsUser() || !s.canRead(r.Context(), tenantID, p.Sub) {
		httpError(w, http.StatusForbidden, errors.New("forbidden"))
		return
	}
	if !s.Store.VectorOK {
		httpError(w, http.StatusNotImplemented, errors.New("semantic search unavailable on this instance"))
		return
	}
	q := r.URL.Query().Get("q")
	if q == "" {
		httpError(w, http.StatusBadRequest, errors.New("q required"))
		return
	}
	topK, _ := strconv.Atoi(r.URL.Query().Get("k"))
	// The query embedding is inference the searching user pays for.
	res, status, err := s.semanticSearch(withSpendSubject(r.Context(), p.Sub), tenantID, q, topK)
	if err != nil {
		httpError(w, status, err)
		return
	}
	s.dropUnreadableHits(r.Context(), p, tenantID, &res)
	writeJSON(w, http.StatusOK, res)
}

// searchResult is the response of every semantic search surface.
type searchResult struct {
	Hits []searchHitJSON `json:"hits"`
	// Reranked is true when Score is the fleet reranker's relevance
	// (§8.4) rather than the cosine similarity.
	Reranked bool `json:"reranked,omitempty"`
}

// searchHitJSON is the provenance contract of every retrieval result
// (§8.3): enough for a citation chip that deep-links into the file.
type searchHitJSON struct {
	NodeID string `json:"node_id"`
	Name   string `json:"name"`
	// SectionID is the STABLE public anchor (§8.3), safe to store in a
	// citation; it survives reindex. Empty for anchorless legacy rows.
	SectionID   string   `json:"section_id,omitempty"`
	SectionPath []string `json:"section_path,omitempty"`
	ChunkIndex  int      `json:"chunk_index"`
	CharStart   int64    `json:"char_start"`
	CharEnd     int64    `json:"char_end"`
	Snippet     string   `json:"snippet"`
	Score       float64  `json:"score"`
	// VectorScore is the cosine similarity when the hit was reranked.
	VectorScore float64 `json:"vector_score,omitempty"`
}

func (s *Server) semanticSearch(ctx context.Context, tenantID, q string, topK int) (searchResult, int, error) {
	emb := s.activeEmbedder()
	vecs, err := emb.Embed(ctx, []string{q}, search.Query)
	if err != nil {
		status, err := inferenceError(err)
		return searchResult{}, status, err
	}
	rr := s.activeReranker()
	hits, err := s.Store.SearchEmbeddings(ctx, tenantID, emb.Space(), vecs[0], recallLimit(topK, rr != nil))
	if err != nil {
		return searchResult{}, http.StatusInternalServerError, err
	}
	hits, reranked := applyRerank(ctx, rr, q, hits, topK)
	return searchResult{Hits: s.hitsToJSON(ctx, tenantID, hits), Reranked: reranked}, http.StatusOK, nil
}

// normTopK applies the search surface's default and ceiling.
func normTopK(topK int) int {
	if topK <= 0 || topK > 50 {
		return 10
	}
	return topK
}

// recallLimit is how many vector candidates to fetch: the caller's topK
// without a reranker; with one, a wider net (4x, between 20 and 50) for
// the cross-encoder to re-order (§8.4).
func recallLimit(topK int, rerank bool) int {
	k := normTopK(topK)
	if !rerank {
		return k
	}
	n := k * 4
	if n < 20 {
		n = 20
	}
	if n > 50 {
		n = 50
	}
	return n
}

// applyRerank re-orders vector candidates by the fleet reranker's
// relevance and keeps the top topK. The reranker is a quality leg, not a
// gate: when it is unconfigured or fails, the vector order stands (logged),
// so search never goes dark because one fleet instance is down.
func applyRerank(ctx context.Context, rr *search.FleetReranker, q string, hits []store.SearchHit, topK int) ([]store.SearchHit, bool) {
	k := normTopK(topK)
	if rr == nil || len(hits) == 0 {
		if len(hits) > k {
			hits = hits[:k]
		}
		return hits, false
	}
	docs := make([]string, len(hits))
	for i, h := range hits {
		docs[i] = h.Content
	}
	res, err := rr.Rerank(ctx, q, docs, k)
	if err != nil {
		log.Printf("search: rerank (%s): %v; returning vector order", rr.Model, err)
		if len(hits) > k {
			hits = hits[:k]
		}
		return hits, false
	}
	out := make([]store.SearchHit, 0, len(res))
	for _, r := range res {
		h := hits[r.Index]
		h.VectorScore = h.Score
		h.Score = r.Score
		out = append(out, h)
	}
	return out, true
}

// hitsToJSON resolves section paths and snippets for a set of hits,
// shared by tenant-scoped and AI-scoped search.
func (s *Server) hitsToJSON(ctx context.Context, tenantID string, hits []store.SearchHit) []searchHitJSON {
	paths := map[string]map[int64][]string{}
	out := make([]searchHitJSON, 0, len(hits))
	for _, h := range hits {
		hit := searchHitJSON{
			NodeID: h.NodeID, Name: h.Name,
			SectionID: h.SectionAnchor, ChunkIndex: h.ChunkIndex,
			CharStart: h.CharStart, CharEnd: h.CharEnd, Score: h.Score,
			VectorScore: h.VectorScore,
		}
		if len(h.Content) > 400 {
			hit.Snippet = h.Content[:400] + "…"
		} else {
			hit.Snippet = h.Content
		}
		if h.SectionID != nil {
			byNode, ok := paths[h.NodeID]
			if !ok {
				byNode = sectionPaths(ctx, s.Store, tenantID, h.NodeID)
				paths[h.NodeID] = byNode
			}
			hit.SectionPath = byNode[*h.SectionID]
		}
		out = append(out, hit)
	}
	return out
}

// sectionPaths builds sectionID -> ["Root", "Title", …] for a file.
func sectionPaths(ctx context.Context, st *store.Store, tenantID, nodeID string) map[int64][]string {
	secs, err := st.ListSections(ctx, tenantID, nodeID)
	if err != nil {
		return map[int64][]string{}
	}
	byID := make(map[int64]*store.Section, len(secs))
	for _, sec := range secs {
		byID[sec.ID] = sec
	}
	out := make(map[int64][]string, len(secs))
	for _, sec := range secs {
		var path []string
		for cur := sec; cur != nil; {
			path = append([]string{cur.Title}, path...)
			if cur.ParentID == nil {
				break
			}
			cur = byID[*cur.ParentID]
		}
		out[sec.ID] = path
	}
	return out
}

// --- Doc tree + section retrieval (agentic RAG legs, §8.5) --------------

type sectionJSON struct {
	// SectionID and ParentID are STABLE public anchors (§8.3), not DB
	// row ids: a citation stored against them survives reindex.
	SectionID string `json:"section_id"`
	ParentID  string `json:"parent_id,omitempty"`
	Title     string `json:"title"`
	Depth     int    `json:"depth"`
	CharStart int64  `json:"char_start"`
	CharEnd   int64  `json:"char_end"`
	PageStart *int   `json:"page_start,omitempty"`
	PageEnd   *int   `json:"page_end,omitempty"`
	Summary   string `json:"summary,omitempty"`
}

// handleDocTree returns a file's section tree (titles + anchors +
// summaries when present): the agent's table of contents.
func (s *Server) handleDocTree(w http.ResponseWriter, r *http.Request, p *Principal) {
	tenantID := r.PathValue("tenantID")
	fileID := r.PathValue("fileID")
	if !s.allowNodeRead(r.Context(), p, tenantID, fileID) {
		httpError(w, http.StatusForbidden, errors.New("forbidden"))
		return
	}
	n, err := s.Store.GetNode(r.Context(), tenantID, fileID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	secs, err := s.Store.ListSections(r.Context(), tenantID, fileID)
	if err != nil {
		httpError(w, http.StatusInternalServerError, err)
		return
	}
	anchorByID := make(map[int64]string, len(secs))
	for _, sec := range secs {
		anchorByID[sec.ID] = sec.Anchor
	}
	out := make([]sectionJSON, 0, len(secs))
	for _, sec := range secs {
		parentAnchor := ""
		if sec.ParentID != nil {
			parentAnchor = anchorByID[*sec.ParentID]
		}
		out = append(out, sectionJSON{
			SectionID: sec.Anchor, ParentID: parentAnchor, Title: sec.Title, Depth: sec.Depth,
			CharStart: sec.CharStart, CharEnd: sec.CharEnd,
			PageStart: sec.PageStart, PageEnd: sec.PageEnd, Summary: sec.Summary,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id": n.ID, "name": n.Name, "sections": out,
	})
}

// handleReadSection returns one whole section's text with provenance —
// the retrieval leg after tree navigation.
func (s *Server) handleReadSection(w http.ResponseWriter, r *http.Request, p *Principal) {
	tenantID := r.PathValue("tenantID")
	fileID := r.PathValue("fileID")
	// The public section id is the stable anchor (§8.3). Legacy int64
	// row ids are still accepted so old links keep resolving.
	anchor := r.PathValue("sectionID")
	if anchor == "" {
		httpError(w, http.StatusBadRequest, errors.New("bad section id"))
		return
	}
	if !s.allowNodeRead(r.Context(), p, tenantID, fileID) {
		httpError(w, http.StatusForbidden, errors.New("forbidden"))
		return
	}
	sec, err := s.Store.GetSectionByAnchor(r.Context(), tenantID, fileID, anchor)
	if errors.Is(err, store.ErrNotFound) {
		if id, perr := strconv.ParseInt(anchor, 10, 64); perr == nil {
			sec, err = s.Store.GetSection(r.Context(), tenantID, id)
		}
	}
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if sec.NodeID != fileID {
		httpError(w, http.StatusNotFound, errors.New("section does not belong to this file"))
		return
	}
	// Converted formats (PDF / Office / images) anchor their sections
	// into the stored docling markdown, not the binary original.
	var raw []byte
	if _, converted, cerr := s.Store.GetConversion(r.Context(), tenantID, fileID); cerr == nil {
		raw = []byte(converted)
	} else {
		rc, err := s.indexContent(r.Context(), tenantID, fileID)
		if err != nil {
			httpError(w, http.StatusInternalServerError, err)
			return
		}
		raw, err = io.ReadAll(io.LimitReader(rc, 8<<20))
		rc.Close()
		if err != nil {
			httpError(w, http.StatusInternalServerError, err)
			return
		}
	}
	start, end := sec.CharStart, sec.CharEnd
	if start < 0 {
		start = 0
	}
	if end > int64(len(raw)) {
		end = int64(len(raw))
	}
	if start > end {
		start = end
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":    fileID,
		"section_id": sec.Anchor,
		"title":      sec.Title,
		"char_start": start,
		"char_end":   end,
		"page_start": sec.PageStart,
		"page_end":   sec.PageEnd,
		"text":       string(raw[start:end]),
	})
}

// allowNodeRead is the shared read authorisation (tenant member or
// grant-holder via the share cascade).
func (s *Server) allowNodeRead(ctx context.Context, p *Principal, tenantID, nodeID string) bool {
	if p.IsLinksAssistant() {
		return s.assistantMayReadShared(ctx, p.Sub, tenantID, nodeID)
	}
	if p.IsAssistant() {
		// The assistant enclave may read a node's content only when the user
		// is a tenant member AND the node is inside the AI-scoped set, or
		// the node is in a share the user opened through the assistant.
		return (s.canRead(ctx, tenantID, p.Sub) && s.aclAllows(ctx, tenantID, nodeID, p.Sub) &&
			s.nodeInAIScope(ctx, tenantID, nodeID)) ||
			s.assistantMayReadShared(ctx, p.Sub, tenantID, nodeID)
	}
	if !p.IsUser() {
		return false
	}
	if s.canRead(ctx, tenantID, p.Sub) && s.aclAllows(ctx, tenantID, nodeID, p.Sub) {
		return true
	}
	return s.hasReadShare(ctx, tenantID, nodeID, p.Sub)
}

// --- Manifest tools -------------------------------------------------------

// toolSearchSemantic is the agentic-RAG entry point: a chat session (or
// any grant/bearer-authenticated agent) searches the drive semantically
// and follows up with get_doc_tree / read_section / read_file.
func (s *Server) toolSearchSemantic(w http.ResponseWriter, r *http.Request, p *Principal) {
	var req struct {
		TenantID string `json:"tenant_id"`
		Query    string `json:"query"`
		TopK     int    `json:"top_k"`
		// AssistantScope restricts results to the AI-scoped node set
		// (§8.7): Memory/, Chat conversations/ and every directory the
		// user enabled for AI. Enforced server-side.
		AssistantScope bool `json:"assistant_scope"`
	}
	if err := readJSON(r, &req); err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	if !(p.IsUser() || p.IsAssistant()) || !s.canRead(r.Context(), req.TenantID, p.Sub) {
		httpError(w, http.StatusForbidden, errors.New("forbidden"))
		return
	}
	// The assistant enclave may only ever see the AI-scoped node set —
	// force the scope regardless of what the caller asked for.
	if p.IsAssistant() {
		req.AssistantScope = true
	}
	if !s.Store.VectorOK {
		httpError(w, http.StatusNotImplemented, errors.New("semantic search unavailable on this instance"))
		return
	}
	if req.Query == "" {
		httpError(w, http.StatusBadRequest, errors.New("query required"))
		return
	}
	var res searchResult
	var status int
	var err error
	// The query embedding is inference the acting user pays for.
	sctx := withSpendSubject(r.Context(), p.Sub)
	if p.IsAssistant() {
		// The user's AI scope plus the shares they opened through the
		// assistant (assistantshares.go).
		res, status, err = s.assistantSearch(sctx, p.Sub, req.TenantID, req.Query, req.TopK)
	} else if req.AssistantScope {
		res, status, err = s.semanticSearchScoped(sctx, req.TenantID, req.Query, req.TopK)
	} else {
		res, status, err = s.semanticSearch(sctx, req.TenantID, req.Query, req.TopK)
	}
	if err != nil {
		httpError(w, status, err)
		return
	}
	if !p.IsAssistant() {
		s.dropUnreadableHits(r.Context(), p, req.TenantID, &res)
	}
	writeJSON(w, http.StatusOK, res)
}

// dropUnreadableHits removes every hit on a node the caller may not read,
// so a folder ACL override holds for search snippets as it does for reads.
func (s *Server) dropUnreadableHits(ctx context.Context, p *Principal, tenantID string, res *searchResult) {
	kept := res.Hits[:0]
	for _, h := range res.Hits {
		if s.allowNodeRead(ctx, p, tenantID, h.NodeID) {
			kept = append(kept, h)
		}
	}
	res.Hits = kept
}

// toolDocTree is get_doc_tree for agents.
func (s *Server) toolDocTree(w http.ResponseWriter, r *http.Request, p *Principal) {
	var req struct {
		TenantID string `json:"tenant_id"`
		FileID   string `json:"file_id"`
	}
	if err := readJSON(r, &req); err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	r2 := r.Clone(r.Context())
	r2.SetPathValue("tenantID", req.TenantID)
	r2.SetPathValue("fileID", req.FileID)
	s.handleDocTree(w, r2, p)
}

// toolReadSection is read_section for agents.
func (s *Server) toolReadSection(w http.ResponseWriter, r *http.Request, p *Principal) {
	var req struct {
		TenantID  string `json:"tenant_id"`
		FileID    string `json:"file_id"`
		SectionID string `json:"section_id"` // stable anchor (§8.3)
	}
	if err := readJSON(r, &req); err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	r2 := r.Clone(r.Context())
	r2.SetPathValue("tenantID", req.TenantID)
	r2.SetPathValue("fileID", req.FileID)
	r2.SetPathValue("sectionID", req.SectionID)
	s.handleReadSection(w, r2, p)
}

// scheduleIndexingChecked queues a rewritten or appended file for indexing
// unless the node or any folder above it is excluded, in which case the
// node is marked skipped and nothing is queued. Content replacement used to
// consult only the node's own mark.
func (s *Server) scheduleIndexingChecked(ctx context.Context, n *store.Node) {
	if _, noIndex, err := s.Store.NodeIndexMeta(ctx, n.TenantID, n.ID); err == nil && noIndex {
		_ = s.Store.SetIndexStatus(ctx, n.TenantID, n.ID, store.IndexSkipped)
		return
	}
	if excluded, err := s.Store.HasNoIndexAncestor(ctx, n.TenantID, n.ID); err == nil && excluded {
		_ = s.Store.SetIndexStatus(ctx, n.TenantID, n.ID, store.IndexSkipped)
		return
	}
	s.scheduleIndexing(ctx, n, false)
}
