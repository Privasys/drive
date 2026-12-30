package api

import (
	"context"
	"crypto/sha256"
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
	before := refOf()

	// Due for rotation at once (the fake's refs carry no rotation time).
	fake.vaultErr = errors.New("only 0/2 shares recovered")
	resp, b := doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", devAuth, provisionBody(user1Handle))
	if resp.StatusCode != http.StatusOK || strings.Contains(string(b), `"rotated"`) {
		t.Fatalf("rotation onto a key no vault serves: %d %s, want the sign-in to go on without it", resp.StatusCode, b)
	}
	if len(fake.regenerated) != 1 || refOf() != before {
		t.Fatalf("regenerated %v, ref %s, want one try and the ref unchanged", fake.regenerated, refOf())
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
	body := fmt.Sprintf(`{"items":[{"tenant_id":%q,"handle":%q,"grant":"g",
		"constellation":{"endpoints":["https://new-1:8443"],"mrenclave":"new00","threshold":1}}]}`, tenantID, sweepNewHandle)
	if resp := doSweep(t, ts, body); resp.Rekeyed != 0 || len(resp.Results) != 1 || !strings.Contains(resp.Results[0].Error, "read back new MEK") {
		t.Fatalf("move onto a key no vault serves: %+v", resp.Results)
	}
	if ref, _ := srv.Store.TenantMekRef(context.Background(), tenantID); !strings.Contains(ref, sweepOldHandle) {
		t.Fatalf("the tenant moved: %s", ref)
	}
}
