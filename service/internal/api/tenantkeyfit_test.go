package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"
)

// A key that does not open the tenant's content is never used: nothing is
// read or written with it, and the right one works again afterwards.
func TestAWrongTenantKeyIsNeverUsed(t *testing.T) {
	right := sha256.Sum256([]byte("right"))
	wrong := sha256.Sum256([]byte("wrong"))
	fake := &fakeMEKs{mek: right[:]}
	var srv *Server
	ts := newFullServer(t, func(s *Server) { s.MEKs = fake; srv = s })
	_, body := doJSON(t, "POST", ts.URL+"/v1/me/tenant", devAuth, "")
	var tenant struct{ ID string }
	_ = json.Unmarshal(body, &tenant)
	if resp, b := doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", devAuth, aTenantKeyBundle); resp.StatusCode != 201 {
		t.Fatalf("key: %d %s", resp.StatusCode, b)
	}
	// Nothing to test the key on yet: the first file still goes in.
	uploadFileForSweep(t, ts, tenant.ID, "kept.txt", "kept")

	fake.mek = wrong[:]
	upload := ts.URL + "/v1/tenants/" + tenant.ID + "/files?name=new.txt&mime=text/plain"
	if resp, b := doJSON(t, "POST", upload, devAuth, "new"); resp.StatusCode < 400 {
		t.Errorf("upload under a wrong key: %d %s", resp.StatusCode, b)
	}
	if resp, b := doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", devAuth, aTenantKeyBundle); resp.StatusCode < 400 {
		t.Errorf("sign-in took a wrong key: %d %s", resp.StatusCode, b)
	}
	if kids, err := srv.Store.ListChildren(context.Background(), tenant.ID, ""); err != nil || len(kids) != 1 {
		t.Fatalf("%d files, %v", len(kids), err)
	}

	fake.mek = right[:]
	uploadFileForSweep(t, ts, tenant.ID, "second.txt", "second")
	// One damaged row does not lock the person out.
	if _, err := srv.Store.DB.Exec(`UPDATE nodes SET wrapped_cek = ? WHERE tenant_id = ? AND name = 'kept.txt'`,
		make([]byte, 80), tenant.ID); err != nil {
		t.Fatal(err)
	}
	if got := readFileForSweep(t, ts, tenant.ID, "second.txt"); got != "second" {
		t.Errorf("read %q", got)
	}
}
