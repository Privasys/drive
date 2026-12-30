package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Privasys/drive/service/internal/vaultmek"
)

// A new key that its vaults do not serve is never relied on, although Drive
// holds a copy from creating it: first set-up and rotation leave the tenant on
// the key it had.
func TestANewKeyIsReadFromItsVaultsBeforeTheTenantMovesToIt(t *testing.T) {
	mek := sha256.Sum256([]byte("vault-held-tenant-mek"))
	fake := &fakeMEKs{mek: mek[:], vaultErr: errors.New("only 0/2 shares recovered")}
	var srv *Server
	ts := newFullServer(t, func(s *Server) { s.MEKs = fake; srv = s })
	_, body := doJSON(t, "POST", ts.URL+"/v1/me/tenant", devAuth, "")
	var tenant struct{ ID string }
	_ = json.Unmarshal(body, &tenant)
	refOf := func() string {
		ref, _ := srv.Store.TenantMekRef(context.Background(), tenant.ID)
		return ref
	}

	if resp, b := doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", devAuth, provisionBody(user1Handle)); resp.StatusCode < 400 {
		t.Fatalf("set-up on a key no vault serves: %d %s", resp.StatusCode, b)
	}
	if ref := refOf(); ref != "" {
		t.Fatalf("the tenant moved to it: %s", ref)
	}

	fake.vaultErr = nil
	if resp, b := doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", devAuth, provisionBody(user1Handle)); resp.StatusCode != http.StatusCreated {
		t.Fatalf("set-up once the vaults serve it: %d %s", resp.StatusCode, b)
	}

	// Due for rotation at once (the fake's refs carry no rotation time).
	fake.vaultErr = errors.New("only 0/2 shares recovered")
	resp, b := doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", devAuth, provisionBody(user1Handle))
	if resp.StatusCode != http.StatusOK || strings.Contains(string(b), `"rotated"`) {
		t.Fatalf("rotation onto a key no vault serves: %d %s, want the sign-in to go on without it", resp.StatusCode, b)
	}
	if len(fake.regenerated) != 1 || !strings.Contains(refOf(), user1Handle) {
		t.Fatalf("regenerated %v, ref %s, want one try and the tenant on its key", fake.regenerated, refOf())
	}
}

// The operator's move re-wraps every file key, so it stops, with nothing
// committed, when the new vaults do not serve the new key.
func TestResweepUnreadableNewKeyCommitsNothing(t *testing.T) {
	ts, srv := newTestServer(t)
	fake := newPerHandleMEKs()
	oldMEK := fake.seed(sweepOldHandle)
	srv.MEKs = fake
	tenantID := createTenantForSweep(t, ts)
	oldRef := vaultmek.Ref{Handle: sweepOldHandle, Endpoints: []string{"https://old-1:8443"}, Threshold: 1}
	if _, err := srv.switchTenantMEK(context.Background(), tenantID, srv.MEK, oldMEK, oldRef); err != nil {
		t.Fatal(err)
	}
	fake.vaultErrFor = sweepNewHandle
	body := fmt.Sprintf(`{"items":[{"tenant_id":%q,"handle":%q,"carry":true,"grant":"g",
		"constellation":{"endpoints":["https://new-1:8443"],"mrenclave":"new00","threshold":1}}]}`, tenantID, sweepNewHandle)
	if resp := doSweep(t, ts, body); resp.Rekeyed != 0 || len(resp.Results) != 1 || !strings.Contains(resp.Results[0].Error, "read back new MEK") {
		t.Fatalf("move onto a key no vault serves: %+v", resp.Results)
	}
	if ref, _ := srv.Store.TenantMekRef(context.Background(), tenantID); !strings.Contains(ref, sweepOldHandle) {
		t.Fatalf("the tenant moved: %s", ref)
	}
}

// Restore and fresh start, the last lines of defence, commit nothing either
// when the vaults do not serve the new key.
func TestRestoreAndFreshStartReadTheNewKeyFromItsVaults(t *testing.T) {
	mek := sha256.Sum256([]byte("vault-held-tenant-mek"))
	fake := &fakeMEKs{mek: mek[:]}
	var srv *Server
	ts := newFullServer(t, func(s *Server) { s.MEKs = fake; srv = s })
	_, body := doJSON(t, "POST", ts.URL+"/v1/me/tenant", devAuth, "")
	var tenant struct{ ID string }
	_ = json.Unmarshal(body, &tenant)
	if resp, b := doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", devAuth, provisionBody(user1Handle)); resp.StatusCode != http.StatusCreated {
		t.Fatalf("set-up: %d %s", resp.StatusCode, b)
	}
	before, _ := srv.Store.TenantMekRef(context.Background(), tenant.ID)
	unmoved := func(what string, resp *http.Response, b []byte) {
		t.Helper()
		if resp.StatusCode < 400 {
			t.Fatalf("%s onto a key no vault serves: %d %s", what, resp.StatusCode, b)
		}
		if ref, _ := srv.Store.TenantMekRef(context.Background(), tenant.ID); ref != before {
			t.Fatalf("%s moved the tenant: %s", what, ref)
		}
	}
	fake.vaultErr = errors.New("only 0/2 shares recovered")
	restore := strings.TrimSuffix(provisionBody(user1Handle), "}") + `,"recovered_mek_b64":"` + base64.StdEncoding.EncodeToString(mek[:]) + `"}`
	resp, b := doJSON(t, "POST", ts.URL+"/v1/me/tenant/key/revault", devAuth, restore)
	unmoved("restore", resp, b)
	fake.lost, fake.regenErr = user1Handle, errors.New("cannot read the current key")
	resp, b = doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", devAuth, provisionBody(user1Handle))
	unmoved("fresh start", resp, b)

	fake.vaultErr = nil
	if resp, b := doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", devAuth, provisionBody(user1Handle)); resp.StatusCode != http.StatusCreated ||
		!strings.Contains(string(b), `"fresh_start":true`) {
		t.Fatalf("fresh start once the vaults serve the key: %d %s", resp.StatusCode, b)
	}
}

// A rotation that keeps failing shows in the operator's key records, and
// leaves them once one succeeds.
func TestFailedRotationsShowInTheRecords(t *testing.T) {
	mek := sha256.Sum256([]byte("vault-held-tenant-mek"))
	fake := &fakeMEKs{mek: mek[:]}
	var srv *Server
	ts := newFullServer(t, func(s *Server) { s.MEKs = fake; srv = s })
	_, _ = doJSON(t, "POST", ts.URL+"/v1/me/tenant", devAuth, "")
	rearm := func() {
		t.Helper()
		if resp, b := doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", devAuth, provisionBody(user1Handle)); resp.StatusCode >= 400 {
			t.Fatalf("key: %d %s", resp.StatusCode, b)
		}
	}
	rearm() // set-up
	fake.regenErr = errors.New("the vaults refused the grant")
	rearm()
	rearm()
	f := srv.rotationFailures()
	if len(f) != 1 {
		t.Fatalf("failures = %v, want one tenant", f)
	}
	for id, one := range f {
		if one.Count != 2 || !strings.Contains(one.Error, "refused the grant") || len(id) > 8 {
			t.Fatalf("%s: %+v", id, one)
		}
	}
	fake.regenErr = nil
	rearm()
	if f := srv.rotationFailures(); len(f) != 0 {
		t.Fatalf("after a success: %v", f)
	}
}
