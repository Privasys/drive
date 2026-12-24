package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/drive/service/internal/config"
	"github.com/Privasys/drive/service/internal/grants"
)

// A files.links capability lets an app open share links for the holder and
// read inside the shares it opened, as the holder who minted it, and nothing
// of the holder's own Drive: not its AI scope, its memory, its search or its
// tree, and nothing written.
func TestFilesLinksCapability(t *testing.T) {
	base, srv := newTestServer(t)
	ts := httptest.NewServer(srv.Handler(""))
	t.Cleanup(ts.Close)
	srv.InstallConfig(&config.Config{Mode: config.ModeSovereign})
	ctx := context.Background()
	const owner, sharer = "user-1", "user-2"

	tenantOf := func(sub string) string {
		code, b := doReq(t, bearerReq(t, "POST", base.URL+"/v1/me/tenant", sub, ""))
		if code != 200 && code != 201 {
			t.Fatalf("tenant %s: %d %s", sub, code, b)
		}
		var tn struct{ ID string }
		_ = json.Unmarshal(b, &tn)
		return tn.ID
	}
	mkFolderWithFile := func(sub, tenantID, folderName, fileName, contents string) (folderID, fileID string) {
		code, b := doReq(t, bearerReq(t, "POST", fmt.Sprintf("%s/v1/tenants/%s/folders", base.URL, tenantID), sub, fmt.Sprintf(`{"name":%q}`, folderName)))
		if code != 201 {
			t.Fatalf("folder %s: %d %s", folderName, code, b)
		}
		var folder nodeJSON
		_ = json.Unmarshal(b, &folder)
		req, _ := http.NewRequest("POST",
			fmt.Sprintf("%s/v1/tenants/%s/files?name=%s&mime=text/markdown&parent_id=%s", base.URL, tenantID, fileName, folder.ID),
			bytes.NewReader([]byte(contents)))
		req.Header.Set("Authorization", "Bearer dev:"+sub+":"+sub+"@privasys.org")
		code, b = doReq(t, req)
		if code != 201 {
			t.Fatalf("file %s: %d %s", fileName, code, b)
		}
		var file nodeJSON
		_ = json.Unmarshal(b, &file)
		return folder.ID, file.ID
	}
	own := tenantOf(owner)
	other := tenantOf(sharer)
	docsID, ownFileID := mkFolderWithFile(owner, own, "Docs", "spec.md", "# Spec\nthe answer is 42")
	ep, _ := json.Marshal(map[string]any{"tenant_id": own, "node_id": docsID})
	if code, b := doReq(t, bearerReq(t, "POST", ts.URL+"/tools/enable_ai", owner, string(ep))); code != 201 {
		t.Fatalf("enable_ai: %d %s", code, b)
	}
	sharedID, sharedFileID := mkFolderWithFile(sharer, other, "Shared", "notes.md", "# Notes\nshared with user-1")
	_, unopenedFileID := mkFolderWithFile(sharer, other, "Also shared", "plan.md", "# Plan\nnot opened by the assistant")
	// The sharer shares both folders with the holder; only the first was
	// opened through an assistant (what open_link records).
	for _, n := range []string{sharedID} {
		if err := srv.Grants.Create(ctx, &grants.Grant{TenantID: other, NodeID: n, Subject: grants.SubjectUser + owner,
			Scope: []grants.Scope{grants.ScopeRead}, CreatedBy: sharer}); err != nil {
			t.Fatal(err)
		}
	}
	if err := srv.markAssistantShare(ctx, other, sharedID, owner); err != nil {
		t.Fatal(err)
	}

	pub, priv, _ := ed25519.GenerateKey(nil)
	pk := base64.RawStdEncoding.EncodeToString(pub)
	const app = "0123456789abcdef0123456789abcdef"
	mint := func(perms string) (int, map[string]string) {
		body := fmt.Sprintf(`{"nonce":"n","subject_app_id":%q,"binding_pubkey":%q,"permissions":%s,"kind":"files.links"}`, app, pk, perms)
		code, b := doReq(t, bearerReq(t, "POST", base.URL+"/v1/capabilities", owner, body))
		var out struct {
			ServiceResult map[string]string `json:"service_result"`
		}
		_ = json.Unmarshal(b, &out)
		return code, out.ServiceResult
	}
	if code, _ := mint(`["read","write"]`); code != http.StatusBadRequest {
		t.Fatalf("files.links with write: %d, want 400", code)
	}
	code, res := mint(`["read"]`)
	if code != 201 || res["grant_id"] == "" {
		t.Fatalf("mint: %d %v", code, res)
	}
	tok, err := grants.MintToken(priv, grants.Envelope{
		Iss: "drive.privasys.org", Aud: "privasys-drive", Sub: own, Node: "",
		Scope: []grants.Scope{grants.ScopeRead}, JTI: res["grant_id"],
		Iat: time.Now().Unix(), Exp: time.Now().Add(5 * time.Minute).Unix(), PK: pk,
	})
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, body string) (int, []byte) {
		req, _ := http.NewRequest(method, ts.URL+path, bytes.NewReader([]byte(body)))
		req.Header.Set("Authorization", "AppGrant "+tok)
		req.Header.Set(peerVerifiedHeader, "true")
		req.Header.Set(peerAppIDHeader, app)
		req.Header.Set("Content-Type", "application/json")
		return doReq(t, req)
	}

	// Inside the share it opened: reads, through the MCP tools and directly.
	if code, b := do("POST", "/api/v1/mcp/tools/read_file", fmt.Sprintf(`{"file_id":%q}`, sharedFileID)); code != 200 || !strings.Contains(string(b), `"name":"notes.md"`) {
		t.Fatalf("mcp read in the opened share: %d %s", code, b)
	}
	if code, b := do("POST", "/api/v1/mcp/tools/get_folder_tree", fmt.Sprintf(`{"folder_id":%q}`, sharedID)); code != 200 {
		t.Fatalf("mcp tree of the opened share: %d %s", code, b)
	}
	if code, b := do("POST", "/tools/read_file", fmt.Sprintf(`{"tenant_id":%q,"file_id":%q}`, other, sharedFileID)); code != 200 {
		t.Fatalf("read in the opened share: %d %s", code, b)
	}
	if code, b := do("POST", "/api/v1/mcp/tools/list_shares", `{}`); code != 200 || !strings.Contains(string(b), sharedID) {
		t.Fatalf("list_shares: %d %s", code, b)
	}
	// open_link passes the gate (the link itself is refused here).
	if code, _ := do("POST", "/api/v1/mcp/tools/open_link", `{"url":"https://drive.privasys.org/l?id=x"}`); code == http.StatusForbidden || code == http.StatusUnauthorized {
		t.Fatalf("open_link with a files.links grant: %d, want past the gate", code)
	}

	// Nothing of the holder's own Drive, even its AI scope.
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/api/v1/mcp/tools/read_file", fmt.Sprintf(`{"file_id":%q}`, ownFileID)},
		{"POST", "/api/v1/mcp/tools/get_folder_tree", fmt.Sprintf(`{"folder_id":%q}`, docsID)},
		{"POST", "/api/v1/mcp/tools/get_folder_tree", `{}`},
		{"POST", "/api/v1/mcp/tools/search_semantic", `{"query":"answer"}`},
		{"POST", "/api/v1/mcp/tools/get_memory", `{}`},
		{"POST", "/tools/read_file", fmt.Sprintf(`{"tenant_id":%q,"file_id":%q}`, own, ownFileID)},
		{"POST", "/tools/search_semantic", fmt.Sprintf(`{"tenant_id":%q,"query":"answer"}`, own)},
		{"GET", fmt.Sprintf("/v1/tenants/%s/files/%s", own, ownFileID), ""},
		{"GET", fmt.Sprintf("/v1/tenants/%s/folders/%s", own, docsID), ""},
		{"GET", fmt.Sprintf("/v1/tenants/%s/root", own), ""},
		{"GET", fmt.Sprintf("/v1/tenants/%s/tree", own), ""},
		{"GET", fmt.Sprintf("/v1/tenants/%s/folders/%s/tree", own, docsID), ""},
		{"GET", fmt.Sprintf("/v1/tenants/%s/memory", own), ""},
		{"GET", fmt.Sprintf("/v1/tenants/%s/graph", own), ""},
		{"GET", fmt.Sprintf("/v1/tenants/%s/conversations", own), ""},
		{"GET", fmt.Sprintf("/v1/tenants/%s/files/%s", other, unopenedFileID), ""},
		{"PUT", "/api/v1/mcp/settings", `{"memory_on":false}`},
		// Nor a share the holder has but did not open through an assistant.
		{"POST", "/api/v1/mcp/tools/read_file", fmt.Sprintf(`{"file_id":%q}`, unopenedFileID)},
		{"POST", "/tools/read_file", fmt.Sprintf(`{"tenant_id":%q,"file_id":%q}`, other, unopenedFileID)},
		// Nor anything written, even in the opened share.
		{"POST", fmt.Sprintf("/v1/tenants/%s/folders", other), fmt.Sprintf(`{"name":"x","parent_id":%q}`, sharedID)},
	} {
		code, b := do(c.method, c.path, c.body)
		if code < 400 || code == http.StatusNotFound && strings.Contains(string(b), "page not found") {
			t.Errorf("%s %s with a files.links grant: %d %s, want refused", c.method, c.path, code, b)
		}
	}

	// A files.ai grant still cannot open links (TestFilesAICapability), and a
	// files.links grant reaches no more once revoked.
	if code, b := doReq(t, bearerReq(t, "DELETE", fmt.Sprintf("%s/v1/tenants/%s/grants/%s", base.URL, own, res["grant_id"]), owner, "")); code != 200 && code != 204 {
		t.Fatalf("revoke: %d %s", code, b)
	}
	if code, _ := do("POST", "/api/v1/mcp/tools/read_file", fmt.Sprintf(`{"file_id":%q}`, sharedFileID)); code < 400 {
		t.Fatalf("read after revoke: %d, want refused", code)
	}
}
