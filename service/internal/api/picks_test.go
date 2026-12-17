package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Privasys/drive/service/internal/config"
	"github.com/Privasys/drive/service/internal/grants"
)

const pickTestApp = "0123456789abcdef0123456789abcdef"

type pickFixture struct {
	t        *testing.T
	url      string
	srv      *Server
	priv     ed25519.PrivateKey
	pk       string
	tenant   string
	folderID string
	fileID   string
	capTok   map[string]string // holder sub -> AppGrant token of their capability
}

func newPickFixture(t *testing.T) *pickFixture {
	t.Helper()
	ts, srv := newTestServer(t)
	srv.InstallConfig(&config.Config{Mode: config.ModeSovereign, MgmtBaseURL: "https://cp.invalid"})
	prev := pickResolve
	pickResolve = func(_ context.Context, _ string, appID string) (*appResolution, error) {
		return &appResolution{AppID: appID, Name: "harness", DisplayName: "Privasys AI",
			Hostname: "harness.apps.privasys.org", ImageDigest: "d",
			CustomDomains: []string{"ai.privasys.org"}}, nil
	}
	t.Cleanup(func() { pickResolve = prev })
	pub, priv, _ := ed25519.GenerateKey(nil)
	f := &pickFixture{t: t, url: ts.URL, srv: srv, priv: priv,
		pk: base64.RawStdEncoding.EncodeToString(pub), capTok: map[string]string{}}
	f.tenant = f.personalTenant("user-1")
	f.folderID = f.mkFolder("user-1", f.tenant, "Reports")
	f.fileID = f.upload("user-1", f.tenant, f.folderID, "notes.txt", "the picked file")
	f.connect("user-1")
	return f
}

func (f *pickFixture) personalTenant(sub string) string {
	code, b := doReq(f.t, bearerReq(f.t, "POST", f.url+"/v1/me/tenant", sub, ""))
	if code != 200 && code != 201 {
		f.t.Fatalf("tenant: %d %s", code, b)
	}
	var out struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(b, &out)
	return out.ID
}

func (f *pickFixture) mkFolder(sub, tenant, name string) string {
	code, b := doReq(f.t, bearerReq(f.t, "POST", fmt.Sprintf("%s/v1/tenants/%s/folders", f.url, tenant), sub, fmt.Sprintf(`{"name":%q}`, name)))
	if code != 201 {
		f.t.Fatalf("folder: %d %s", code, b)
	}
	var n nodeJSON
	_ = json.Unmarshal(b, &n)
	return n.ID
}

func (f *pickFixture) upload(sub, tenant, parent, name, body string) string {
	req, _ := http.NewRequest("POST", fmt.Sprintf("%s/v1/tenants/%s/files?name=%s&mime=text/plain&parent_id=%s", f.url, tenant, name, parent),
		strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer dev:"+sub+":"+sub+"@privasys.org")
	code, b := doReq(f.t, req)
	if code != 201 {
		f.t.Fatalf("upload: %d %s", code, b)
	}
	var n nodeJSON
	_ = json.Unmarshal(b, &n)
	return n.ID
}

// connect approves the app's storage.folder capability for sub, as the
// wallet would, bound to the fixture's key.
func (f *pickFixture) connect(sub string) {
	body := fmt.Sprintf(`{"nonce":"n","subject_app_id":%q,"binding_pubkey":%q,"permissions":["read","write"],"kind":"storage.folder","request":{"label":"Harness"}}`, pickTestApp, f.pk)
	code, b := doReq(f.t, bearerReq(f.t, "POST", f.url+"/v1/capabilities", sub, body))
	if code != 201 {
		f.t.Fatalf("capability: %d %s", code, b)
	}
	var out struct {
		ServiceResult map[string]string `json:"service_result"`
	}
	_ = json.Unmarshal(b, &out)
	f.capTok[sub] = f.token(out.ServiceResult["grant_id"], out.ServiceResult["tenant_id"], out.ServiceResult["node_id"])
}

func (f *pickFixture) token(grantID, tenant, node string) string {
	tok, err := grants.MintToken(f.priv, grants.Envelope{
		Iss: "test", Aud: appGrantAudience, Sub: tenant, Node: node, JTI: grantID,
		Iat: time.Now().Unix(), Exp: time.Now().Add(5 * time.Minute).Unix(), PK: f.pk,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return tok
}

// pickReq is the person's call from Drive's page: their sealed session.
func pickReq(t *testing.T, method, url, sub, body string) *http.Request {
	req := sealedReq(t, method, url, sub, "", body)
	req.Header.Set(transportHeader, "sealed")
	return req
}

func (f *pickFixture) pick(sub, body string) (int, pickResult) {
	code, b := doReq(f.t, pickReq(f.t, "POST", f.url+"/v1/picks", sub, body))
	var out pickResult
	_ = json.Unmarshal(b, &out)
	if code != 201 {
		f.t.Logf("pick: %d %s", code, b)
	}
	return code, out
}

// use calls the pick route as the attested app.
func (f *pickFixture) use(method string, it pickItem, holderTok, peerApp string, body []byte) (int, []byte, http.Header) {
	req, _ := http.NewRequest(method, fmt.Sprintf("%s/v1/pick/%s/content", f.url, it.GrantID), bytes.NewReader(body))
	req.Header.Set("Authorization", "AppGrant "+f.token(it.GrantID, it.TenantID, it.NodeID))
	if holderTok != "" {
		req.Header.Set(holderGrantHeader, holderTok)
	}
	req.Header.Set(peerVerifiedHeader, "true")
	req.Header.Set(peerAppIDHeader, peerApp)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return resp.StatusCode, buf.Bytes(), resp.Header
}

func TestPickAppView(t *testing.T) {
	f := newPickFixture(t)
	code, b := doReq(t, pickReq(t, "GET", f.url+"/v1/picks/apps/"+pickTestApp, "user-1", ""))
	var v pickAppView
	_ = json.Unmarshal(b, &v)
	if code != 200 || !v.Connected || v.DisplayName != "Privasys AI" ||
		strings.Join(v.Origins, ",") != "https://ai.privasys.org,https://harness.apps.privasys.org" {
		t.Fatalf("app view: %d %s", code, b)
	}
	f.personalTenant("user-2")
	code, b = doReq(t, pickReq(t, "GET", f.url+"/v1/picks/apps/"+pickTestApp, "user-2", ""))
	_ = json.Unmarshal(b, &v)
	if code != 200 || v.Connected {
		t.Fatalf("someone who never connected the app: %d %s", code, b)
	}
}

func TestPickOpenIsSingleUseAndOnlyOnItsRoute(t *testing.T) {
	f := newPickFixture(t)
	code, res := f.pick("user-1", fmt.Sprintf(`{"app_id":%q,"mode":"open","nonce":"n1","files":[{"tenant_id":%q,"node_id":%q}]}`, pickTestApp, f.tenant, f.fileID))
	if code != 201 || len(res.Items) != 1 || res.Items[0].Name != "notes.txt" || res.Type != "privasys-drive-pick" || res.Nonce != "n1" {
		t.Fatalf("pick: %d %+v", code, res)
	}
	it := res.Items[0]

	// Not on the ordinary routes.
	req, _ := http.NewRequest("GET", fmt.Sprintf("%s/v1/tenants/%s/files/%s", f.url, f.tenant, f.fileID), nil)
	req.Header.Set("Authorization", "AppGrant "+f.token(it.GrantID, it.TenantID, it.NodeID))
	req.Header.Set(peerVerifiedHeader, "true")
	req.Header.Set(peerAppIDHeader, pickTestApp)
	if code, _ := doReq(t, req); code != http.StatusUnauthorized {
		t.Fatalf("pick grant on the ordinary download route: %d, want 401", code)
	}
	// Not without the holder's capability, nor from another app.
	if code, _, _ := f.use("GET", it, "", pickTestApp, nil); code != http.StatusUnauthorized {
		t.Fatalf("no holder grant: %d, want 401", code)
	}
	if code, _, _ := f.use("GET", it, f.capTok["user-1"], "ffffffffffffffffffffffffffffffff", nil); code != http.StatusUnauthorized {
		t.Fatalf("another app: %d, want 401", code)
	}

	code, body, h := f.use("GET", it, f.capTok["user-1"], pickTestApp, nil)
	if code != 200 || string(body) != "the picked file" {
		t.Fatalf("download: %d %q", code, body)
	}
	if h.Get("X-Content-Type-Options") != "nosniff" || !strings.HasPrefix(h.Get("Content-Disposition"), "attachment") ||
		h.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("download headers: %v", h)
	}
	if code, _, _ := f.use("GET", it, f.capTok["user-1"], pickTestApp, nil); code != http.StatusGone {
		t.Fatalf("second download: %d, want 410", code)
	}
}

func TestPickSamePerson(t *testing.T) {
	f := newPickFixture(t)
	f.personalTenant("user-2")
	f.connect("user-2")
	_, res := f.pick("user-1", fmt.Sprintf(`{"app_id":%q,"mode":"open","nonce":"n","files":[{"tenant_id":%q,"node_id":%q}]}`, pickTestApp, f.tenant, f.fileID))
	it := res.Items[0]
	// The app acting for user-2 cannot use what user-1 chose, and trying does
	// not spend the pick.
	if code, _, _ := f.use("GET", it, f.capTok["user-2"], pickTestApp, nil); code != http.StatusForbidden {
		t.Fatalf("another holder's capability: %d, want 403", code)
	}
	// The pick token itself is not a holder capability.
	if code, _, _ := f.use("GET", it, f.token(it.GrantID, it.TenantID, it.NodeID), pickTestApp, nil); code != http.StatusForbidden {
		t.Fatalf("pick as its own holder grant: %d, want 403", code)
	}
	if code, _, _ := f.use("GET", it, f.capTok["user-1"], pickTestApp, nil); code != 200 {
		t.Fatalf("the right holder after refusals: %d, want 200", code)
	}
}

func TestPickSaveOneCommitAndNoOverwrite(t *testing.T) {
	f := newPickFixture(t)
	_, res := f.pick("user-1", fmt.Sprintf(`{"app_id":%q,"mode":"save","nonce":"s","tenant_id":%q,"folder_id":%q,"name":"report.html"}`, pickTestApp, f.tenant, f.folderID))
	if len(res.Items) != 1 || res.Items[0].Name != "report.html" {
		t.Fatalf("save pick: %+v", res)
	}
	it := res.Items[0]
	// A save pick does not read.
	if code, _, _ := f.use("GET", it, f.capTok["user-1"], pickTestApp, nil); code != http.StatusForbidden {
		t.Fatalf("download on a save pick: %d, want 403", code)
	}

	// Two concurrent uploads: exactly one commits.
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i], _, _ = f.use("PUT", it, f.capTok["user-1"], pickTestApp, []byte(fmt.Sprintf("<script>alert(%d)</script>", i)))
		}(i)
	}
	wg.Wait()
	created, refused := 0, 0
	for _, c := range codes {
		switch c {
		case http.StatusCreated:
			created++
		case http.StatusConflict, http.StatusGone: // still staging, or already committed
			refused++
		}
	}
	if created != 1 || refused != 1 {
		t.Fatalf("concurrent uploads: %v, want one 201 and one 409 or 410", codes)
	}

	// A second pick for the same name gets a new name, and nothing is
	// overwritten; the active type is stored inert.
	_, res = f.pick("user-1", fmt.Sprintf(`{"app_id":%q,"mode":"save","nonce":"s2","tenant_id":%q,"folder_id":%q,"name":"report.html"}`, pickTestApp, f.tenant, f.folderID))
	code, b, _ := f.use("PUT", res.Items[0], f.capTok["user-1"], pickTestApp, []byte("second"))
	var saved struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(b, &saved)
	if code != 201 || saved.Name != "report (2).html" {
		t.Fatalf("second save: %d %s", code, b)
	}
	code, b = doReq(t, bearerReq(t, "GET", fmt.Sprintf("%s/v1/tenants/%s/folders/%s", f.url, f.tenant, f.folderID), "user-1", ""))
	if code != 200 || !strings.Contains(string(b), `"report.html"`) || !strings.Contains(string(b), `"report (2).html"`) ||
		strings.Contains(string(b), `"text/html"`) {
		t.Fatalf("folder after saves: %d %s", code, b)
	}
}

func TestPickRefusals(t *testing.T) {
	f := newPickFixture(t)
	open := func(sub, files string) int {
		code, _ := f.pick(sub, fmt.Sprintf(`{"app_id":%q,"mode":"open","nonce":"n","files":%s}`, pickTestApp, files))
		return code
	}
	one := fmt.Sprintf(`[{"tenant_id":%q,"node_id":%q}]`, f.tenant, f.fileID)
	// Someone who never connected the app.
	f.personalTenant("user-3")
	if code := open("user-3", one); code != http.StatusPreconditionFailed {
		t.Fatalf("not connected: %d, want 412", code)
	}
	// Someone else's file.
	f.connect("user-3")
	if code := open("user-3", one); code != http.StatusNotFound {
		t.Fatalf("another holder's file: %d, want 404", code)
	}
	// A folder.
	if code := open("user-1", fmt.Sprintf(`[{"tenant_id":%q,"node_id":%q}]`, f.tenant, f.folderID)); code != http.StatusBadRequest {
		t.Fatalf("folder in an open pick: %d, want 400", code)
	}
	// A key from the page that is not the approved one.
	other, _, _ := ed25519.GenerateKey(nil)
	code, _ := f.pick("user-1", fmt.Sprintf(`{"app_id":%q,"mode":"open","nonce":"n","pk":%q,"files":%s}`, pickTestApp, base64.RawStdEncoding.EncodeToString(other), one))
	if code != http.StatusBadRequest {
		t.Fatalf("foreign pk: %d, want 400", code)
	}
	// More than the file limit.
	many := make([]string, pickMaxFiles+1)
	for i := range many {
		many[i] = fmt.Sprintf(`{"tenant_id":%q,"node_id":"n%d"}`, f.tenant, i)
	}
	if code := open("user-1", "["+strings.Join(many, ",")+"]"); code != http.StatusBadRequest {
		t.Fatalf("too many files: %d, want 400", code)
	}
	// The hourly limit.
	for i := 0; i < pickPerHour; i++ {
		if code := open("user-1", one); code != 201 {
			t.Fatalf("pick %d: %d", i, code)
		}
	}
	if code := open("user-1", one); code != http.StatusTooManyRequests {
		t.Fatalf("over the hourly limit: %d, want 429", code)
	}
}

func TestPickNameAndMime(t *testing.T) {
	for in, want := range map[string]string{"../../etc/passwd": "passwd", "a\x00b.txt": "ab.txt", "..": "", " report.md ": "report.md"} {
		if got := sanitisePickName(in); got != want {
			t.Errorf("sanitisePickName(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"x.html": "text/plain", "x.SVG": "text/plain", "x.js": "text/plain", "x.pdf": "application/pdf", "x": "application/octet-stream"} {
		if got := inertMime(in); got != want {
			t.Errorf("inertMime(%q) = %q, want %q", in, got, want)
		}
	}
}

// A pick is made only by the person in Drive's page (their sealed session):
// never by an app with its capability, nor with a bearer token an app could
// hold for the person, nor by a guest.
func TestPickOnlyFromDrivesPage(t *testing.T) {
	f := newPickFixture(t)
	body := fmt.Sprintf(`{"app_id":%q,"mode":"open","nonce":"n","files":[{"tenant_id":%q,"node_id":%q}]}`, pickTestApp, f.tenant, f.fileID)

	if code, _ := doReq(t, bearerReq(t, "POST", f.url+"/v1/picks", "user-1", body)); code != http.StatusForbidden {
		t.Fatalf("bearer: %d, want 403", code)
	}
	req, _ := http.NewRequest("POST", f.url+"/v1/picks", strings.NewReader(body))
	req.Header.Set("Authorization", "AppGrant "+f.capTok["user-1"])
	req.Header.Set(peerVerifiedHeader, "true")
	req.Header.Set(peerAppIDHeader, pickTestApp)
	if code, _ := doReq(t, req); code != http.StatusForbidden {
		t.Fatalf("the app's own capability: %d, want 403", code)
	}
	guest := sealedReq(t, "POST", f.url+"/v1/picks", "user-1", "", body)
	guest.Header.Set(transportHeader, "direct")
	if code, _ := doReq(t, guest); code != http.StatusForbidden {
		t.Fatalf("guest: %d, want 403", code)
	}
	// A wallet bearer on the direct leg: the runtime asserts the sub, but it
	// is a token an app could hold.
	direct := sealedReq(t, "POST", f.url+"/v1/picks", "user-1", "", body)
	direct.Header.Set(transportHeader, "direct")
	direct.Header.Set(attestationLevelHeader, "verified")
	if code, _ := doReq(t, direct); code != http.StatusForbidden {
		t.Fatalf("direct-leg bearer: %d, want 403", code)
	}
	// A tool token: the runtime names the tool it came through.
	tool := pickReq(t, "POST", f.url+"/v1/picks", "user-1", body)
	tool.Header.Set(subViaHeader, "some-agent")
	if code, _ := doReq(t, tool); code != http.StatusForbidden {
		t.Fatalf("tool token: %d, want 403", code)
	}
	if code, _ := f.pick("user-1", body); code != 201 {
		t.Fatalf("sealed session: %d, want 201", code)
	}
}

// Staging comes before the pick is consumed, so it is bounded: one upload in
// flight per pick, and a cap on all staged bytes.
func TestPickStagingBounds(t *testing.T) {
	f := newPickFixture(t)
	_, res := f.pick("user-1", fmt.Sprintf(`{"app_id":%q,"mode":"save","nonce":"s","tenant_id":%q,"folder_id":%q,"name":"a.txt"}`, pickTestApp, f.tenant, f.folderID))
	it := res.Items[0]

	f.srv.pickInflight.Store(it.GrantID, struct{}{})
	if code, _, _ := f.use("PUT", it, f.capTok["user-1"], pickTestApp, []byte("x")); code != http.StatusConflict {
		t.Fatalf("second upload while one stages: %d, want 409", code)
	}
	f.srv.pickInflight.Delete(it.GrantID)

	f.srv.pickMu.Lock()
	f.srv.pickStaged = pickStagingCap
	f.srv.pickMu.Unlock()
	if code, _, _ := f.use("PUT", it, f.capTok["user-1"], pickTestApp, []byte("x")); code != http.StatusServiceUnavailable {
		t.Fatalf("over the staging cap: %d, want 503", code)
	}
	f.srv.pickMu.Lock()
	f.srv.pickStaged = 0
	f.srv.pickMu.Unlock()

	// Neither refusal spent the pick, and the allowance is given back.
	if code, _, _ := f.use("PUT", it, f.capTok["user-1"], pickTestApp, []byte("x")); code != http.StatusCreated {
		t.Fatalf("upload after refusals: %d, want 201", code)
	}
	f.srv.pickMu.Lock()
	left := f.srv.pickStaged
	f.srv.pickMu.Unlock()
	if left != 0 {
		t.Fatalf("staging allowance not released: %d", left)
	}
}

// The commit itself: of concurrent consumers of one grant, exactly one wins.
func TestPickConsumeIsOnce(t *testing.T) {
	f := newPickFixture(t)
	_, res := f.pick("user-1", fmt.Sprintf(`{"app_id":%q,"mode":"save","nonce":"s","tenant_id":%q,"folder_id":%q,"name":"a.txt"}`, pickTestApp, f.tenant, f.folderID))
	id := res.Items[0].GrantID
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := f.srv.Grants.Consume(context.Background(), id, "{}")
			if err != nil {
				t.Error(err)
				return
			}
			if ok {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("consumers that won: %d, want 1", wins)
	}
}
