package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Privasys/drive/service/internal/vaultmek"
)

// The app id newFullServer sets, and user-1's (devAuth) own key namespace.
const (
	testAppHex  = "9e107d9d52bb4c2e8f257673a955a0d1"
	user1Handle = "apps.privasys.org/" + testAppHex + "/data/c6c289e49e9c05b2145860387b73bcb1/mek/v1"
)

// plantedMEKs answers Provision with "already exists" for a handle that
// holds a key, and reads that key's owner back as the vaults would.
type plantedMEKs struct {
	*perHandleMEKs
	owner  map[string]string // handle -> the owner's subject
	policy map[string]string // handle -> a stored policy replacing the default
}

func newPlantedMEKs() *plantedMEKs {
	return &plantedMEKs{perHandleMEKs: newPerHandleMEKs(), owner: map[string]string{}, policy: map[string]string{}}
}

func (f *plantedMEKs) plant(handle, ownerSub string) {
	f.seed(handle)
	f.owner[handle] = ownerSub
}

func (f *plantedMEKs) Provision(ctx context.Context, b vaultmek.Bundle) (vaultmek.Ref, error) {
	if _, ok := f.owner[b.Handle]; ok {
		// With the error comes where that key is, as from the client.
		return vaultmek.Ref{Handle: b.Handle, Endpoints: b.Endpoints, MrenclaveHex: b.MrenclaveHex, Threshold: b.Threshold},
			errors.New("vaultmek: create share on v:1: key already exists")
	}
	return f.perHandleMEKs.Provision(ctx, b)
}

func (f *plantedMEKs) ReadStoredPolicy(_ context.Context, ref vaultmek.Ref) (json.RawMessage, uint32, error) {
	if p, ok := f.policy[ref.Handle]; ok {
		return json.RawMessage(p), 1, nil
	}
	sub, ok := f.owner[ref.Handle]
	if !ok {
		return nil, 0, errors.New("no such key")
	}
	return json.RawMessage(fmt.Sprintf(`{"version":1,"principals":{"owner":{"Oidc":{"issuer":"https://privasys.id","sub":%q}}}}`, sub)), 1, nil
}

func provisionBody(handle string) string {
	return fmt.Sprintf(`{"grant":"g","handle":%q,"constellation":{"endpoints":["v:1"],"mrenclave":"00","attestation_server":"as","threshold":1}}`, handle)
}

func TestTenantKeyRefusesAHandleOutsideTheCallersName(t *testing.T) {
	fake := newPlantedMEKs()
	ts := newFullServer(t, func(s *Server) { s.MEKs = fake })
	_, _ = doJSON(t, "POST", ts.URL+"/v1/me/tenant", devAuth, "")

	for _, h := range []string{
		"apps.privasys.org/" + testAppHex + "/data/" + dataOwnerRef("user-2") + "/mek/v1",                 // someone else's
		"apps.privasys.org/0123456789abcdef0123456789abcdef/data/c6c289e49e9c05b2145860387b73bcb1/mek/v1", // another app
		user1Handle + "/x",
		strings.TrimSuffix(user1Handle, "v1") + "v0",
		strings.TrimSuffix(user1Handle, "v1") + "v01",
		"h",
	} {
		resp, body := doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", devAuth, provisionBody(h))
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "handle_not_own") {
			t.Errorf("%s: %d %s, want 400 handle_not_own", h, resp.StatusCode, body)
		}
	}
	if len(fake.keys) != 0 {
		t.Fatalf("a key was created: %v", fake.keys)
	}
}

func TestTenantKeyDoesNotTakeAnotherPersonsKeyAtItsHandle(t *testing.T) {
	fake := newPlantedMEKs()
	var srv *Server
	ts := newFullServer(t, func(s *Server) { s.MEKs = fake; srv = s })
	_, body := doJSON(t, "POST", ts.URL+"/v1/me/tenant", devAuth, "")
	var tenant struct{ ID string }
	_ = json.Unmarshal(body, &tenant)

	fake.plant(user1Handle, "user-2")
	resp, body := doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", devAuth, provisionBody(user1Handle))
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(body), "key_not_own") {
		t.Fatalf("planted key: %d %s, want 409 key_not_own", resp.StatusCode, body)
	}
	if ref, _ := srv.Store.TenantMekRef(context.Background(), tenant.ID); ref != "" {
		t.Fatalf("the tenant moved onto the planted key: %s", ref)
	}
}

func TestTenantKeyTakesItsOwnKeyLeftByAnInterruptedSetUp(t *testing.T) {
	fake := newPlantedMEKs()
	var srv *Server
	ts := newFullServer(t, func(s *Server) { s.MEKs = fake; srv = s })
	_, body := doJSON(t, "POST", ts.URL+"/v1/me/tenant", devAuth, "")
	var tenant struct{ ID string }
	_ = json.Unmarshal(body, &tenant)

	fake.plant(user1Handle, "user-1")
	resp, body := doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", devAuth, provisionBody(user1Handle))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("own key: %d %s, want 201", resp.StatusCode, body)
	}
	if ref, _ := srv.Store.TenantMekRef(context.Background(), tenant.ID); !strings.Contains(ref, user1Handle) {
		t.Fatalf("tenant ref %q, want %s", ref, user1Handle)
	}
}

func TestRevaultRefusesAHandleOutsideTheCallersName(t *testing.T) {
	fake := newPlantedMEKs()
	ts := newFullServer(t, func(s *Server) { s.MEKs = fake })
	_, _ = doJSON(t, "POST", ts.URL+"/v1/me/tenant", devAuth, "")
	resp, body := doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", devAuth, provisionBody(user1Handle))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("provision: %d %s", resp.StatusCode, body)
	}
	other := "apps.privasys.org/" + testAppHex + "/data/" + dataOwnerRef("user-2") + "/mek/v2"
	resp, body = doJSON(t, "POST", ts.URL+"/v1/me/tenant/key/revault", devAuth,
		fmt.Sprintf(`{"recovered_mek_b64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","grant":"g","handle":%q,"constellation":{"endpoints":["v:1"],"mrenclave":"00","threshold":1}}`, other))
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "handle_not_own") {
		t.Fatalf("revault at another's handle: %d %s, want 400 handle_not_own", resp.StatusCode, body)
	}
}

func TestResweepDoesNotTakeAnotherPersonsKeyAtTheNextHandle(t *testing.T) {
	ts, srv := newTestServer(t)
	srv.Platform.AppID = "9e107d9d-52bb-4c2e-8f25-7673a955a0d1"
	fake := newPlantedMEKs()
	oldMEK := fake.seed(user1Handle)
	srv.MEKs = fake
	tenantID := createTenantForSweep(t, ts)
	oldRef := vaultmek.Ref{Handle: user1Handle, Endpoints: []string{"https://old-1:8443"}, Threshold: 1}
	if _, err := srv.switchTenantMEK(context.Background(), tenantID, srv.MEK, oldMEK, oldRef); err != nil {
		t.Fatal(err)
	}
	next, _ := vaultmek.NextGeneration(user1Handle)
	fake.plant(next, "user-2")

	resp := doSweep(t, ts, fmt.Sprintf(`{"items":[{"tenant_id":%q,"carry":true,"grant":"g","constellation":{"endpoints":["https://new-1:8443"],"mrenclave":"new00","threshold":1}}]}`, tenantID))
	if resp.Rekeyed != 0 || len(resp.Results) != 1 || !strings.Contains(resp.Results[0].Error, "key_not_own") {
		t.Fatalf("sweep onto a planted key: %+v", resp)
	}
	if ref, _ := srv.Store.TenantMekRef(context.Background(), tenantID); !strings.Contains(ref, `"`+user1Handle+`"`) {
		t.Fatalf("tenant ref moved: %s", ref)
	}
}

func TestOwnerIsOnlyTheCallerAtTheTrustedProvider(t *testing.T) {
	const iss = "https://privasys.id"
	for _, c := range []struct {
		name, policy string
		want         bool
	}{
		{"legacy owner at privasys.id", `{"principals":{"owner":{"Oidc":{"issuer":"https://privasys.id","sub":"user-1"}}}}`, true},
		{"owner at the privasys.id provider", `{"principals":{"owner":{"Oidc":{"sub":"user-1","provider":1}}},"providers":[{"iss":"https://other.example"},{"iss":"https://privasys.id"}]}`, true},
		{"same sub at another provider", `{"principals":{"owner":{"Oidc":{"sub":"user-1","provider":1}}},"providers":[{"iss":"https://privasys.id"},{"iss":"https://evil.example"}]}`, false},
		{"same sub, provider out of range", `{"principals":{"owner":{"Oidc":{"sub":"user-1","provider":3}}},"providers":[{"iss":"https://privasys.id"}]}`, false},
		{"same sub, provider and no providers", `{"principals":{"owner":{"Oidc":{"sub":"user-1","provider":0}}}}`, false},
		{"provider at privasys.id, issuer elsewhere", `{"principals":{"owner":{"Oidc":{"issuer":"https://evil.example","sub":"user-1","provider":0}}},"providers":[{"iss":"https://privasys.id"}]}`, false},
		{"same sub, legacy issuer elsewhere", `{"principals":{"owner":{"Oidc":{"issuer":"https://evil.example","sub":"user-1"}}}}`, false},
		{"same sub, issuer with a trailing slash", `{"principals":{"owner":{"Oidc":{"issuer":"https://privasys.id/","sub":"user-1"}}}}`, false},
		{"another sub", `{"principals":{"owner":{"Oidc":{"issuer":"https://privasys.id","sub":"user-2"}}}}`, false},
		{"a holder owner", `{"principals":{"owner":{"Holder":{"id":"x"}}}}`, false},
		{"two owner forms", `{"principals":{"owner":{"Oidc":{"issuer":"https://privasys.id","sub":"user-1"},"Tee":{"name":"x"}}}}`, false},
		{"no owner", `{"principals":{}}`, false},
		{"not json", `x`, false},
	} {
		if got := ownerIs(json.RawMessage(c.policy), "user-1", iss); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestTenantKeyDoesNotTakeAKeyOwnedByTheSameSubjectElsewhere(t *testing.T) {
	fake := newPlantedMEKs()
	var srv *Server
	ts := newFullServer(t, func(s *Server) { s.MEKs = fake; srv = s })
	_, body := doJSON(t, "POST", ts.URL+"/v1/me/tenant", devAuth, "")
	var tenant struct{ ID string }
	_ = json.Unmarshal(body, &tenant)

	fake.plant(user1Handle, "user-1")
	fake.policy[user1Handle] = `{"version":1,"principals":{"owner":{"Oidc":{"sub":"user-1","provider":1}}},"providers":[{"iss":"https://privasys.id"},{"iss":"https://evil.example"}]}`
	resp, body := doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", devAuth, provisionBody(user1Handle))
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(body), "key_not_own") {
		t.Fatalf("key owned by user-1 at another provider: %d %s, want 409 key_not_own", resp.StatusCode, body)
	}
	if ref, _ := srv.Store.TenantMekRef(context.Background(), tenant.ID); ref != "" {
		t.Fatalf("the tenant moved onto it: %s", ref)
	}
}
