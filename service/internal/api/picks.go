package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/drive/service/internal/grants"
	"github.com/Privasys/drive/service/internal/store"
)

// The file picker: an app the holder already connected asks for one file to be
// saved, or for some files to be read, and the holder chooses which in Drive's
// own page (drive.privasys.org/pick), the way an operating system's file
// picker works. The app never sees the Drive's tree. What it gets is one
// grant per file (open) or one grant on the chosen folder (save), each:
//
//   - bound to the binding key of the capability the holder already approved
//     for that app in their wallet, taken from Drive's record of it, never
//     from the page's address;
//   - usable only by that app, as an attested caller, on /v1/pick/{id}/content;
//   - usable once, consumed atomically, and dead after pickTTL either way;
//   - usable only for the holder who chose it: the app presents, beside the
//     pick, its capability for the holder it acts for, and the two must name
//     the same person.
//
// The holder's choice in Drive's page, under their own session, is the
// consent; no wallet card is asked per pick (agreed with Security and
// Bertrand, 2026-12-16).

const (
	capabilityKindFilesPick = "files.pick"

	pickModeOpen = "open"
	pickModeSave = "save"

	pickTTL      = 10 * time.Minute
	pickMaxFiles = 20
	pickMaxBytes = 100 << 20
	pickPerHour  = 30
	// pickStagingCap bounds the bytes of save uploads staged on /data at
	// once, across all picks: staging comes before the pick is consumed, so
	// without it one app could fill the volume with uploads that never commit.
	pickStagingCap = 4 * pickMaxBytes

	// scopeCreate is a save pick's scope: one new file in the folder. It is
	// not write, so no ordinary route would honour it even if one were asked.
	scopeCreate grants.Scope = "create"

	// holderGrantHeader carries the AppGrant token of the capability the app
	// holds for the person it acts for (the same-person check).
	holderGrantHeader = "X-Drive-Holder-Grant"
)

// pickResolve looks an app up on the control plane. A variable so tests can
// answer without one.
var pickResolve = resolveApp

// --- the holder's side: what the picker page calls -----------------------

// pickAppView is what the picker page shows before anything is chosen.
type pickAppView struct {
	AppID       string   `json:"app_id"`
	DisplayName string   `json:"display_name"`
	Origins     []string `json:"origins"`
	// Connected is false when the holder has no capability for the app yet:
	// the page then says to connect it first and offers no choice.
	Connected bool `json:"connected"`
}

type pickFileRef struct {
	TenantID string `json:"tenant_id"`
	NodeID   string `json:"node_id"`
}

type createPickRequest struct {
	AppID string `json:"app_id"`
	Mode  string `json:"mode"`
	Nonce string `json:"nonce"`
	// open
	Files []pickFileRef `json:"files"`
	// save
	TenantID string `json:"tenant_id"`
	FolderID string `json:"folder_id"`
	Name     string `json:"name"`
	// Not used to bind anything. A page that still sends one is refused when
	// it differs from the key Drive holds for the app.
	PK string `json:"pk"`
}

// pickItem is one grant handed to the app.
type pickItem struct {
	GrantID  string `json:"grant_id"`
	TenantID string `json:"tenant_id"`
	NodeID   string `json:"node_id"`
	Name     string `json:"name"`
	Size     int64  `json:"size,omitempty"`
	Expires  int64  `json:"expires_unix"`
}

type pickResult struct {
	Type    string     `json:"type"`
	Nonce   string     `json:"nonce"`
	Mode    string     `json:"mode"`
	AppID   string     `json:"app_id"`
	Items   []pickItem `json:"items"`
	Origins []string   `json:"origins"`
}

func (s *Server) handlePickApp(w http.ResponseWriter, r *http.Request, p *Principal) {
	if !pickHolder(r, p) {
		httpError(w, http.StatusForbidden, errors.New("files are chosen for an app only in Drive's own page"))
		return
	}
	appID := pickAppID(r.PathValue("appID"))
	if appID == "" {
		httpError(w, http.StatusBadRequest, errors.New("app id required"))
		return
	}
	res, origins, err := s.pickApp(r.Context(), appID)
	if err != nil {
		httpError(w, http.StatusBadGateway, err)
		return
	}
	capability, err := s.holderCapability(r.Context(), p.Sub, appID)
	if err != nil {
		httpError(w, storeErrorStatus(err), err)
		return
	}
	writeJSON(w, http.StatusOK, pickAppView{
		AppID:       appID,
		DisplayName: displayNameOf(res),
		Origins:     origins,
		Connected:   capability != nil,
	})
}

func (s *Server) handleCreatePick(w http.ResponseWriter, r *http.Request, p *Principal) {
	if !pickHolder(r, p) {
		httpError(w, http.StatusForbidden, errors.New("files are chosen for an app only in Drive's own page"))
		return
	}
	var req createPickRequest
	if err := readJSON(r, &req); err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	ctx := r.Context()
	appID := pickAppID(req.AppID)
	if appID == "" {
		httpError(w, http.StatusBadRequest, errors.New("app_id must be an app id"))
		return
	}
	if req.Nonce == "" || len(req.Nonce) > 128 {
		httpError(w, http.StatusBadRequest, errors.New("nonce required (at most 128 characters)"))
		return
	}
	if req.Mode != pickModeOpen && req.Mode != pickModeSave {
		httpError(w, http.StatusBadRequest, errors.New("mode must be open or save"))
		return
	}

	// The key comes from the capability the holder approved for this app.
	capability, err := s.holderCapability(ctx, p.Sub, appID)
	if err != nil {
		httpError(w, storeErrorStatus(err), err)
		return
	}
	if capability == nil {
		httpError(w, http.StatusPreconditionFailed, errors.New("connect this app to your Drive first"))
		return
	}
	if req.PK != "" && !sameKey(req.PK, capability.BindingPubkey) {
		httpError(w, http.StatusBadRequest, errors.New("pk does not match the key this app was approved with"))
		return
	}

	_, origins, err := s.pickApp(ctx, appID)
	if err != nil {
		httpError(w, http.StatusBadGateway, err)
		return
	}

	// Validate the whole choice before anything is granted or counted.
	var planned []plannedPick
	switch req.Mode {
	case pickModeOpen:
		planned, err = s.planOpen(ctx, p.Sub, req.Files)
	case pickModeSave:
		planned, err = s.planSave(ctx, p.Sub, req.TenantID, req.FolderID, req.Name)
	}
	if err != nil {
		var pe *pickError
		if errors.As(err, &pe) {
			httpError(w, pe.status, pe)
			return
		}
		httpError(w, http.StatusInternalServerError, err)
		return
	}

	if !s.pickLimiter.allow(p.Sub, time.Now()) {
		httpError(w, http.StatusTooManyRequests,
			fmt.Errorf("you have chosen files for apps %d times in the last hour; try again later", pickPerHour))
		return
	}

	expires := time.Now().UTC().Add(pickTTL)
	out := pickResult{Type: "privasys-drive-pick", Nonce: req.Nonce, Mode: req.Mode, AppID: appID, Origins: origins}
	for _, pl := range planned {
		meta, _ := json.Marshal(map[string]string{
			"kind":       capabilityKindFilesPick,
			"mode":       req.Mode,
			"name":       pl.name,
			"app_id":     appID,
			"holder_cap": capability.ID,
			"nonce":      req.Nonce,
			"via":        "picker",
		})
		g := &grants.Grant{
			TenantID:      pl.tenantID,
			NodeID:        pl.nodeID,
			Subject:       grants.SubjectApp + appID,
			Scope:         []grants.Scope{pl.scope},
			CreatedBy:     p.Sub,
			BindingPubkey: capability.BindingPubkey,
			Meta:          string(meta),
			ExpiresAt:     &expires,
		}
		if err := s.Grants.Create(ctx, g); err != nil {
			httpError(w, http.StatusInternalServerError, err)
			return
		}
		s.recordPick(pl.tenantID, appID, "pick-"+req.Mode, pl.nodeID, 0)
		out.Items = append(out.Items, pickItem{
			GrantID: g.ID, TenantID: pl.tenantID, NodeID: pl.nodeID,
			Name: pl.name, Size: pl.size, Expires: expires.Unix(),
		})
	}
	writeJSON(w, http.StatusCreated, out)
}

// pickHolder reports whether p is the person themself, in Drive's page: their
// sealed session from Drive's web UI (the wallet-vouched sub the enclave relay
// asserts), never an app. The choice in that page is the consent, so nothing
// an app could hold for the person may make a pick: not an AppGrant, not an
// attested caller acting for them, and not a bearer token, which an app could
// have been given for that person. The runtime also asserts X-Privasys-Sub for
// a bearer on the direct leg and for a tool token (naming the tool in
// X-Privasys-Sub-Via), so the transport must be the sealed session and no tool
// may be named. A guest (no wallet) owns no drive.
func pickHolder(r *http.Request, p *Principal) bool {
	return p != nil && p.IsUser() && p.Via == viaSealed && !p.Guest &&
		r.Header.Get(transportHeader) == "sealed" &&
		strings.TrimSpace(r.Header.Get(subViaHeader)) == ""
}

// subViaHeader names the tool through which the runtime asserted
// X-Privasys-Sub (a tool token's client). Absent when the person signed in to
// Drive itself.
const subViaHeader = "X-Privasys-Sub-Via"

type plannedPick struct {
	tenantID, nodeID, name string
	size                   int64
	scope                  grants.Scope
}

type pickError struct {
	status int
	msg    string
}

func (e *pickError) Error() string { return e.msg }

func pickErr(status int, format string, a ...any) error {
	return &pickError{status: status, msg: fmt.Sprintf(format, a...)}
}

func (s *Server) planOpen(ctx context.Context, holder string, files []pickFileRef) ([]plannedPick, error) {
	if len(files) == 0 {
		return nil, pickErr(http.StatusBadRequest, "choose at least one file")
	}
	if len(files) > pickMaxFiles {
		return nil, pickErr(http.StatusBadRequest, "choose at most %d files", pickMaxFiles)
	}
	seen := map[string]bool{}
	out := make([]plannedPick, 0, len(files))
	for _, f := range files {
		key := f.TenantID + "/" + f.NodeID
		if f.TenantID == "" || f.NodeID == "" || seen[key] {
			return nil, pickErr(http.StatusBadRequest, "each file is named once, by tenant_id and node_id")
		}
		seen[key] = true
		n, err := s.Store.GetNode(ctx, f.TenantID, f.NodeID)
		if err != nil || !s.holderMayRead(ctx, f.TenantID, f.NodeID, holder) {
			return nil, pickErr(http.StatusNotFound, "file not found")
		}
		// Files only: a folder would hand over its whole subtree.
		if n.Kind != store.NodeFile {
			return nil, pickErr(http.StatusBadRequest, "%q is a folder; choose files", n.Name)
		}
		if n.PlainSize > pickMaxBytes {
			return nil, pickErr(http.StatusRequestEntityTooLarge, "%q is larger than %d MB", n.Name, pickMaxBytes>>20)
		}
		out = append(out, plannedPick{tenantID: f.TenantID, nodeID: n.ID, name: n.Name, size: n.PlainSize, scope: grants.ScopeRead})
	}
	return out, nil
}

func (s *Server) planSave(ctx context.Context, holder, tenantID, folderID, name string) ([]plannedPick, error) {
	name = sanitisePickName(name)
	if name == "" {
		return nil, pickErr(http.StatusBadRequest, "a file name is required")
	}
	if tenantID == "" || folderID == "" {
		return nil, pickErr(http.StatusBadRequest, "choose a folder")
	}
	n, err := s.Store.GetNode(ctx, tenantID, folderID)
	if err != nil || !s.holderMayWrite(ctx, tenantID, folderID, holder) {
		return nil, pickErr(http.StatusNotFound, "folder not found")
	}
	if n.Kind != store.NodeFolder {
		return nil, pickErr(http.StatusBadRequest, "choose a folder")
	}
	return []plannedPick{{tenantID: tenantID, nodeID: n.ID, name: name, scope: scopeCreate}}, nil
}

// holderCapability is the newest active capability the holder approved for
// the app in their wallet (storage.folder or files.ai), or nil.
func (s *Server) holderCapability(ctx context.Context, holder, appID string) (*grants.Grant, error) {
	tenant, err := s.Store.PersonalTenantOf(ctx, holder)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	rows, err := s.Grants.ListAppGrantsForTenant(ctx, tenant.ID)
	if err != nil {
		return nil, err
	}
	for _, g := range rows { // newest first
		if g.CreatedBy == holder && isWalletCapability(g) &&
			grants.NormaliseAppSubject(g.Subject) == appID && g.BindingPubkey != "" {
			return g, nil
		}
	}
	return nil, nil
}

// isWalletCapability reports whether g is a capability the holder approved
// in their wallet: the only grants a pick may borrow its key from, and the
// only ones the app may present for the same-person check.
func isWalletCapability(g *grants.Grant) bool {
	var meta map[string]string
	if g == nil || g.Meta == "" || json.Unmarshal([]byte(g.Meta), &meta) != nil {
		return false
	}
	if meta["via"] != "wallet-capability" {
		return false
	}
	switch meta["kind"] {
	case "", capabilityKindStorageFolder, capabilityKindFilesAI:
		return true
	}
	return false
}

func (s *Server) holderMayRead(ctx context.Context, tenantID, nodeID, holder string) bool {
	if s.canRead(ctx, tenantID, holder) && s.aclAllows(ctx, tenantID, nodeID, holder) {
		return true
	}
	return s.hasReadShare(ctx, tenantID, nodeID, holder)
}

func (s *Server) holderMayWrite(ctx context.Context, tenantID, nodeID, holder string) bool {
	return s.canWrite(ctx, tenantID, holder) && s.aclAllows(ctx, tenantID, nodeID, holder)
}

// --- the app's side: using a pick ------------------------------------------

// verifyPick authenticates a use of a pick: the pick's own AppGrant token
// (every check verifyAppGrant makes, attested caller included), the route's
// grant id, and the same-person check against the capability the app holds
// for the person it acts for.
func (s *Server) verifyPick(r *http.Request, mode string) (*grants.Grant, int, error) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "AppGrant ")
	if !ok {
		return nil, http.StatusUnauthorized, errors.New("an AppGrant token for the pick is required")
	}
	g, _, err := s.verifyAppGrantToken(r, strings.TrimSpace(tok))
	if errors.Is(err, errGrantInactive) {
		return nil, http.StatusGone, errors.New("this pick was already used or has expired")
	}
	if err != nil {
		return nil, http.StatusUnauthorized, err
	}
	meta := pickMetaOf(g)
	if meta["kind"] != capabilityKindFilesPick || g.ID != r.PathValue("grantID") {
		return nil, http.StatusUnauthorized, errors.New("not this pick")
	}
	if meta["mode"] != mode {
		return nil, http.StatusForbidden, fmt.Errorf("this pick is for %s", meta["mode"])
	}
	holderTok := strings.TrimSpace(strings.TrimPrefix(r.Header.Get(holderGrantHeader), "AppGrant "))
	if holderTok == "" {
		return nil, http.StatusUnauthorized, fmt.Errorf("%s is required", holderGrantHeader)
	}
	hg, _, err := s.verifyAppGrantToken(r, holderTok)
	if err != nil {
		return nil, http.StatusUnauthorized, fmt.Errorf("holder grant: %w", err)
	}
	if !isWalletCapability(hg) ||
		grants.NormaliseAppSubject(hg.Subject) != grants.NormaliseAppSubject(g.Subject) ||
		!sameKey(hg.BindingPubkey, g.BindingPubkey) {
		return nil, http.StatusForbidden, errors.New("holder grant is not this app's capability")
	}
	if hg.CreatedBy != g.CreatedBy {
		return nil, http.StatusForbidden, errors.New("the pick was made by someone other than the person this app acts for")
	}
	return g, 0, nil
}

func (s *Server) handlePickDownload(w http.ResponseWriter, r *http.Request) {
	g, status, err := s.verifyPick(r, pickModeOpen)
	if err != nil {
		httpError(w, status, err)
		return
	}
	ctx := r.Context()
	// The holder's own access is checked again now: a pick does not outlive
	// the holder's right to the file.
	if !s.holderMayRead(ctx, g.TenantID, g.NodeID, g.CreatedBy) {
		httpError(w, http.StatusForbidden, errors.New("the holder no longer has this file"))
		return
	}
	n, err := s.Store.GetNode(ctx, g.TenantID, g.NodeID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if n.Kind != store.NodeFile {
		httpError(w, http.StatusConflict, errors.New("not a file"))
		return
	}
	if n.PlainSize > pickMaxBytes {
		httpError(w, http.StatusRequestEntityTooLarge, fmt.Errorf("the file is now larger than %d MB", pickMaxBytes>>20))
		return
	}
	ok, err := s.Grants.Consume(ctx, g.ID, consumedMeta(g))
	if err != nil {
		httpError(w, http.StatusInternalServerError, err)
		return
	}
	if !ok {
		httpError(w, http.StatusGone, errors.New("this pick was already used or has expired"))
		return
	}
	reader := pickPrincipal(g, grants.ScopeRead)
	n, rc, status, err := s.openFile(ctx, reader, g.TenantID, g.NodeID)
	if err != nil {
		httpError(w, status, err)
		return
	}
	defer rc.Close()
	setInertContentHeaders(w, n.Name)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(n.PlainSize, 10))
	written, _ := io.Copy(w, rc)
	s.recordPick(g.TenantID, grants.NormaliseAppSubject(g.Subject), "pick-read", g.NodeID, written)
}

func (s *Server) handlePickUpload(w http.ResponseWriter, r *http.Request) {
	g, status, err := s.verifyPick(r, pickModeSave)
	if err != nil {
		httpError(w, status, err)
		return
	}
	ctx := r.Context()
	if !s.holderMayWrite(ctx, g.TenantID, g.NodeID, g.CreatedBy) {
		httpError(w, http.StatusForbidden, errors.New("the holder can no longer write to this folder"))
		return
	}
	if r.ContentLength > pickMaxBytes {
		httpError(w, http.StatusRequestEntityTooLarge, fmt.Errorf("a file is at most %d MB", pickMaxBytes>>20))
		return
	}
	// One upload at a time per pick: a second, while the first is staging,
	// would only take space on /data that the pick can never commit twice.
	if _, busy := s.pickInflight.LoadOrStore(g.ID, struct{}{}); busy {
		httpError(w, http.StatusConflict, errors.New("an upload for this pick is already in progress"))
		return
	}
	defer s.pickInflight.Delete(g.ID)
	// And a bound on everything staged at once, reserving the declared size,
	// or the most a file may be when none is declared.
	reserve := int64(pickMaxBytes)
	if r.ContentLength >= 0 {
		reserve = r.ContentLength
	}
	if !s.reservePickStaging(reserve) {
		httpError(w, http.StatusServiceUnavailable, errors.New("Drive is busy receiving other files; try again shortly"))
		return
	}
	defer s.releasePickStaging(reserve)
	// Stage the whole body first. Nothing is consumed until it has arrived
	// within the limit, so an upload that fails on the way leaves the pick
	// usable; only the commit below consumes it.
	staged, size, err := s.stagePickBody(r.Body, reserve)
	if err != nil {
		var pe *pickError
		if errors.As(err, &pe) {
			httpError(w, pe.status, pe)
			return
		}
		httpError(w, http.StatusBadRequest, err)
		return
	}
	defer func() {
		staged.Close()
		_ = os.Remove(staged.Name())
	}()

	// One commit per pick: of two concurrent uploads, the one whose update
	// finds the grant still open proceeds, the other is refused here.
	ok, err := s.Grants.Consume(ctx, g.ID, consumedMeta(g))
	if err != nil {
		httpError(w, http.StatusInternalServerError, err)
		return
	}
	if !ok {
		httpError(w, http.StatusGone, errors.New("this pick was already used or has expired"))
		return
	}
	name, err := s.freePickName(ctx, g.TenantID, g.NodeID, pickMetaOf(g)["name"])
	if err != nil {
		httpError(w, storeErrorStatus(err), err)
		return
	}
	if _, err := staged.Seek(0, io.SeekStart); err != nil {
		httpError(w, http.StatusInternalServerError, err)
		return
	}
	writer := pickPrincipal(g, grants.ScopeWrite)
	n, status, err := s.uploadFileInto(ctx, writer, g.TenantID, g.NodeID, name, inertMime(name), staged,
		uploadOpts{declared: size})
	if err != nil {
		httpError(w, status, err)
		return
	}
	s.recordPick(g.TenantID, grants.NormaliseAppSubject(g.Subject), "pick-saved", n.ID, n.PlainSize)
	writeJSON(w, http.StatusCreated, map[string]any{"name": n.Name, "size": n.PlainSize})
}

// pickPrincipal is the app, confined to the one node of its pick, for the
// internal read or write that follows a verified, consumed pick.
func pickPrincipal(g *grants.Grant, scope grants.Scope) *Principal {
	c := *g
	c.Scope = []grants.Scope{scope}
	return &Principal{Sub: g.Subject, Via: viaAppGrant, Grant: &c}
}

// reservePickStaging takes n bytes of the staging allowance, or reports that
// it is used up.
func (s *Server) reservePickStaging(n int64) bool {
	s.pickMu.Lock()
	defer s.pickMu.Unlock()
	if s.pickStaged+n > pickStagingCap {
		return false
	}
	s.pickStaged += n
	return true
}

func (s *Server) releasePickStaging(n int64) {
	s.pickMu.Lock()
	s.pickStaged -= n
	s.pickMu.Unlock()
}

// stagePickBody writes the body to /data, refusing it past limit bytes (the
// declared length, or the most a file may be).
func (s *Server) stagePickBody(body io.Reader, limit int64) (*os.File, int64, error) {
	dir := s.stagingDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, 0, err
	}
	f, err := os.CreateTemp(dir, "pick-*")
	if err != nil {
		return nil, 0, err
	}
	n, err := io.Copy(f, io.LimitReader(body, limit+1))
	if err == nil && n > limit {
		err = pickErr(http.StatusRequestEntityTooLarge, "the file is larger than declared, or than %d MB", pickMaxBytes>>20)
	}
	if err != nil {
		f.Close()
		_ = os.Remove(f.Name())
		return nil, 0, err
	}
	return f, n, nil
}

// freePickName is the pick's name, or "name (2).ext" and so on when the
// folder already has one: a save never overwrites.
func (s *Server) freePickName(ctx context.Context, tenantID, folderID, name string) (string, error) {
	ext := path.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 1; i <= 100; i++ {
		candidate := name
		if i > 1 {
			candidate = fmt.Sprintf("%s (%d)%s", stem, i, ext)
		}
		_, err := s.Store.ChildByName(ctx, tenantID, folderID, candidate)
		if errors.Is(err, store.ErrNotFound) {
			return candidate, nil
		}
		if err != nil {
			return "", err
		}
	}
	return "", pickErr(http.StatusConflict, "too many files named %q in this folder", name)
}

// consumedMeta is the pick's meta with the moment it was used.
func consumedMeta(g *grants.Grant) string {
	meta := pickMetaOf(g)
	meta["used_unix"] = strconv.FormatInt(time.Now().Unix(), 10)
	raw, err := json.Marshal(meta)
	if err != nil {
		return g.Meta
	}
	return string(raw)
}

// recordPick puts the pick in the holder's Insights, attributed to the app.
func (s *Server) recordPick(tenantID, appID, event, nodeID string, bytes int64) {
	s.bg.Add(1)
	go func() {
		defer s.bg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := s.Store.RecordAccessEvent(ctx, store.AccessEvent{
			TenantID: tenantID, Sub: grants.SubjectApp + appID, Event: event, NodeID: nodeID, Bytes: bytes,
		}); err != nil {
			log.Printf("picks: record %s: %v", event, err)
		}
	}()
}

func pickMetaOf(g *grants.Grant) map[string]string {
	m := map[string]string{}
	if g != nil && g.Meta != "" {
		_ = json.Unmarshal([]byte(g.Meta), &m)
	}
	return m
}

func pickAppID(s string) string {
	id := grants.NormaliseAppSubject(s)
	if len(id) != 32 {
		return ""
	}
	return id
}

func sameKey(a, b string) bool {
	ka, err1 := decodePubkey(a)
	kb, err2 := decodePubkey(b)
	return err1 == nil && err2 == nil && len(ka) > 0 && string(ka) == string(kb)
}

// sanitisePickName keeps one file name: no path, no control characters, no
// dot-names, bounded length.
func sanitisePickName(s string) string {
	s = strings.TrimSpace(filepath.Base(strings.ReplaceAll(s, "\\", "/")))
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '/' {
			return -1
		}
		return r
	}, s)
	if s == "." || s == ".." || s == "/" {
		return ""
	}
	if len(s) > 200 {
		ext := path.Ext(s)
		if len(ext) > 20 {
			ext = ""
		}
		s = s[:200-len(ext)] + ext
	}
	return s
}

// inertMime is the type hint stored for a file an app saved. Anything a
// browser could run as a page or script is stored as plain text, so it can
// never become active content on drive.privasys.org.
func inertMime(name string) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".html", ".htm", ".xhtml", ".shtml", ".svg", ".svgz", ".xml", ".xsl", ".xslt",
		".js", ".mjs", ".cjs", ".wasm", ".swf", ".mht", ".mhtml":
		return "text/plain"
	}
	if t := mime.TypeByExtension(path.Ext(name)); t != "" {
		if strings.Contains(t, "html") || strings.Contains(t, "xml") || strings.Contains(t, "javascript") {
			return "text/plain"
		}
		return t
	}
	return "application/octet-stream"
}

// setInertContentHeaders makes file content a download, never a page.
func setInertContentHeaders(w http.ResponseWriter, name string) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "sandbox; default-src 'none'")
	h.Set("Content-Disposition", "attachment; filename=\""+sanitiseFilename(name)+"\"")
}

// --- control-plane lookup -------------------------------------------------

type pickAppEntry struct {
	res     *appResolution
	origins []string
	at      time.Time
}

const pickResolveTTL = 60 * time.Second

// pickApp resolves the app's display name and the origins its pages may be
// served from: the platform hostname and the custom domains the control plane
// lists as live. Cached for at most pickResolveTTL, so a released domain stops
// receiving picks within a minute.
func (s *Server) pickApp(ctx context.Context, appID string) (*appResolution, []string, error) {
	s.pickMu.Lock()
	if e, ok := s.pickApps[appID]; ok && time.Since(e.at) < pickResolveTTL {
		s.pickMu.Unlock()
		return e.res, e.origins, nil
	}
	s.pickMu.Unlock()

	cfg := s.CurrentConfig()
	base := ""
	if cfg != nil {
		base = cfg.MgmtBaseURL
	}
	if base == "" {
		return nil, nil, errNoControlPlane
	}
	res, err := pickResolve(ctx, base, appID)
	if err != nil {
		return nil, nil, fmt.Errorf("could not look the app up: %w", err)
	}
	if strings.ReplaceAll(strings.ToLower(res.AppID), "-", "") != appID {
		return nil, nil, errors.New("the control plane answered for another app")
	}
	origins := pickOrigins(res)
	s.pickMu.Lock()
	if s.pickApps == nil {
		s.pickApps = map[string]pickAppEntry{}
	}
	s.pickApps[appID] = pickAppEntry{res: res, origins: origins, at: time.Now()}
	s.pickMu.Unlock()
	return res, origins, nil
}

func pickOrigins(res *appResolution) []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range append([]string{res.Hostname}, res.CustomDomains...) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || strings.ContainsAny(h, "/:@ ") || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, "https://"+h)
	}
	sort.Strings(out)
	return out
}

func displayNameOf(res *appResolution) string {
	if res.DisplayName != "" {
		return res.DisplayName
	}
	if res.Name != "" {
		return res.Name
	}
	return res.AppID
}

// --- rate limit -------------------------------------------------------------

// pickLimiter allows pickPerHour picks per holder in any sliding hour.
type pickLimiter struct {
	mu   sync.Mutex
	seen map[string][]time.Time
}

func (l *pickLimiter) allow(holder string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil {
		l.seen = map[string][]time.Time{}
	}
	cutoff := now.Add(-time.Hour)
	kept := l.seen[holder][:0]
	for _, t := range l.seen[holder] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= pickPerHour {
		l.seen[holder] = kept
		return false
	}
	l.seen[holder] = append(kept, now)
	return true
}
