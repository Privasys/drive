package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Privasys/drive/service/internal/config"
	"github.com/Privasys/drive/service/internal/store"
)

// The re-key to Drive's own subjects must name every identifier Drive holds,
// exactly once, and nothing else; Drive's own markers are not people.
func TestRekeyMappingIsCompleteAndOneToOne(t *testing.T) {
	base, srv := newTestServer(t)
	ctx := context.Background()
	var tenantA string
	for _, sub := range []string{"acct-a", "acct-b"} {
		code, b := doReq(t, bearerReq(t, "POST", base.URL+"/v1/me/tenant", sub, ""))
		if code != 200 && code != 201 {
			t.Fatalf("me/tenant %s: %d %s", sub, code, b)
		}
		if tenantA == "" {
			var tn struct{ ID string }
			_ = json.Unmarshal(b, &tn)
			tenantA = tn.ID
		}
	}
	// An app's access event is Drive's marker, not a person.
	if err := srv.Store.RecordAccessEvent(ctx, store.AccessEvent{TenantID: tenantA, Sub: "app:0123", Event: "pick-read"}); err != nil {
		t.Fatal(err)
	}
	subs, err := srv.Store.ListSubjects(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(subs, ",") != "acct-a,acct-b" {
		t.Fatalf("listed %v, want exactly the two people", subs)
	}
	for name, m := range map[string]map[string]string{
		"incomplete":      {"acct-a": "d-a"},
		"extra":           {"acct-a": "d-a", "acct-b": "d-b", "acct-c": "d-c"},
		"two to one":      {"acct-a": "d-x", "acct-b": "d-x"},
		"onto a held one": {"acct-a": "acct-b", "acct-b": "d-b"},
		"a marker":        {"acct-a": "d-a", "acct-b": "d-b", "app:0123": "d-c"},
		"a marker as new": {"acct-a": "app:9", "acct-b": "d-b"},
		"chain":           {"acct-a": "acct-b", "acct-b": "d-b"},
		"empty new":       {"acct-a": "", "acct-b": "d-b"},
		"unchanged":       {"acct-a": "acct-a", "acct-b": "d-b"},
	} {
		if _, err := srv.Store.RekeySubjects(ctx, m); err == nil {
			t.Fatalf("%s: the mapping was applied", name)
		}
	}
	if subs2, _ := srv.Store.ListSubjects(ctx); strings.Join(subs2, ",") != "acct-a,acct-b" {
		t.Fatalf("a refused mapping changed something: %v", subs2)
	}
	// A personal tenant with two owners would get an arbitrary account.
	if _, err := srv.Store.DB.ExecContext(ctx, `INSERT INTO members (tenant_id, user_sub, role) VALUES (?, ?, ?)`, tenantA, "acct-b", "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Store.RekeySubjects(ctx, map[string]string{"acct-a": "d-a", "acct-b": "d-b"}); err == nil ||
		!strings.Contains(err.Error(), "exactly one owner") {
		t.Fatalf("a tenant with two owners: %v", err)
	}
	if _, err := srv.Store.DB.ExecContext(ctx, `DELETE FROM members WHERE tenant_id = ? AND user_sub = ?`, tenantA, "acct-b"); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Store.RekeySubjects(ctx, map[string]string{"acct-a": "d-a", "acct-b": "d-b"}); err != nil {
		t.Fatalf("a complete mapping: %v", err)
	}
}

// The re-key records the account behind each personal tenant, once. From then
// on the key's owner is that account: the Drive subject selects the tenant,
// and a key or handle under the Drive subject is not the tenant's.
func TestRekeyRecordsTheAccountAndTheKeyStaysTheAccounts(t *testing.T) {
	fake := newPlantedMEKs()
	var srv *Server
	ts := newFullServer(t, func(s *Server) { s.MEKs = fake; srv = s })
	ctx := context.Background()
	_, body := doJSON(t, "POST", ts.URL+"/v1/me/tenant", devAuth, "")
	var tenant struct{ ID string }
	_ = json.Unmarshal(body, &tenant)

	counts, err := srv.Store.RekeySubjects(ctx, map[string]string{"user-1": "drive-1"})
	if err != nil {
		t.Fatal(err)
	}
	if counts["tenants.owner_account"] != 1 {
		t.Fatalf("owner accounts written: %v", counts)
	}
	if acct, _ := srv.Store.OwnerAccountOf(ctx, tenant.ID); acct != "user-1" {
		t.Fatalf("owner account %q, want user-1", acct)
	}
	const driveAuth = "Bearer dev:drive-1:bertrand@privasys.org"
	if _, b := doJSON(t, "POST", ts.URL+"/v1/me/tenant", driveAuth, ""); !strings.Contains(string(b), tenant.ID) {
		t.Fatalf("the Drive subject found another tenant: %s", b)
	}

	// A handle under the Drive subject is not the tenant's key namespace.
	driveHandle := "apps.privasys.org/" + testAppHex + "/data/" + dataOwnerRef("drive-1") + "/mek/v1"
	resp, b := doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", driveAuth, provisionBody(driveHandle))
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(b), "handle_not_own") {
		t.Fatalf("handle under the Drive subject: %d %s, want 400 handle_not_own", resp.StatusCode, b)
	}
	// A key at the account's handle whose vault owner is the Drive subject
	// (not the recorded account) is not taken.
	fake.plant(user1Handle, "drive-1")
	resp, b = doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", driveAuth, provisionBody(user1Handle))
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(b), "key_not_own") {
		t.Fatalf("key owned by the Drive subject: %d %s, want 409 key_not_own", resp.StatusCode, b)
	}
	// The account's own key, at the account's handle, is.
	fake.owner[user1Handle] = "user-1"
	resp, b = doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", driveAuth, provisionBody(user1Handle))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("the account's own key: %d %s, want 201", resp.StatusCode, b)
	}

	// Written once: a later re-key keeps the account.
	if _, err := srv.Store.RekeySubjects(ctx, map[string]string{"drive-1": "drive-2"}); err != nil {
		t.Fatal(err)
	}
	if acct, _ := srv.Store.OwnerAccountOf(ctx, tenant.ID); acct != "user-1" {
		t.Fatalf("owner account after a second re-key %q, want user-1", acct)
	}
	if err := srv.Store.SetOwnerAccountOnce(ctx, tenant.ID, "user-9"); err == nil {
		t.Fatal("a different owner account replaced the recorded one")
	}
	if err := srv.Store.SetOwnerAccountOnce(ctx, tenant.ID, "user-1"); err != nil {
		t.Fatalf("the same owner account again: %v", err)
	}
}

// The runtime's operator statement still works for an operator whose account
// id a re-key retired, on the operator routes; the same identifier as an
// ordinary bearer is refused.
func TestRetiredOperatorKeepsTheOperatorRoutesOnly(t *testing.T) {
	base, srv := newTestServer(t)
	ctx := context.Background()
	if code, b := doReq(t, bearerReq(t, "POST", base.URL+"/v1/me/tenant", "owner-account", "")); code != 200 && code != 201 {
		t.Fatalf("me/tenant: %d %s", code, b)
	}
	if _, err := srv.Store.RekeySubjects(ctx, map[string]string{"owner-account": "owner-new"}); err != nil {
		t.Fatal(err)
	}
	t.Setenv(configureGrantEnv, "1")

	h := srv.configureAuth(srv.toolRekeySubjects)
	req := httptest.NewRequest(http.MethodPost, "/tools/rekey_subjects",
		strings.NewReader(`{"mapping":{"owner-new":"owner-newer"},"reason":"test"}`))
	req.Header.Set(configureGrantHeader, "role=owner; sub=owner-account")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("retired operator on rekey_subjects: %d %s", rec.Code, rec.Body.String())
	}
	if code, b := doReq(t, bearerReq(t, "POST", base.URL+"/v1/me/tenant", "owner-account", "")); code != http.StatusUnauthorized ||
		!strings.Contains(string(b), "identifier_retired") {
		t.Fatalf("retired identifier as a bearer: %d %s", code, b)
	}
}

// Once Drive is on its own subjects, a tenant with no recorded owner account
// is refused rather than having its key owned by a Drive subject.
func TestOwnSubjectsRefuseATenantWithoutAnOwnerAccount(t *testing.T) {
	fake := newPlantedMEKs()
	var srv *Server
	ts := newFullServer(t, func(s *Server) { s.MEKs = fake; srv = s })
	ctx := context.Background()
	cfg := config.Config{}
	if cur := srv.CurrentConfig(); cur != nil {
		cfg = *cur
	}
	cfg.OwnSubjects = true
	srv.InstallConfig(&cfg)

	const driveAuth = "Bearer dev:drive-9:someone@example.org"
	_, body := doJSON(t, "POST", ts.URL+"/v1/me/tenant", driveAuth, "")
	var tenant struct{ ID string }
	_ = json.Unmarshal(body, &tenant)
	for _, h := range []string{
		"apps.privasys.org/" + testAppHex + "/data/" + dataOwnerRef("drive-9") + "/mek/v1",
		user1Handle,
	} {
		resp, b := doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", driveAuth, provisionBody(h))
		if resp.StatusCode != http.StatusConflict || !strings.Contains(string(b), "owner_account_missing") {
			t.Fatalf("%s: %d %s, want 409 owner_account_missing", h, resp.StatusCode, b)
		}
	}
	if len(fake.keys) != 0 {
		t.Fatalf("a key was created: %v", fake.keys)
	}
	// With the account recorded (as grant provisioning will), the key is the
	// account's, at the account's handle.
	if err := srv.Store.SetOwnerAccountOnce(ctx, tenant.ID, "user-1"); err != nil {
		t.Fatal(err)
	}
	if resp, b := doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", driveAuth, provisionBody(user1Handle)); resp.StatusCode != http.StatusCreated {
		t.Fatalf("with the account recorded: %d %s, want 201", resp.StatusCode, b)
	}
}

// own_subjects is one-way: configure refuses to turn it off again, and a
// configure that leaves it out keeps it on.
func TestOwnSubjectsIsOneWay(t *testing.T) {
	var srv *Server
	ts := newFullServer(t, func(s *Server) { srv = s })
	for _, c := range []struct {
		body string
		want int
	}{
		{`{"mode":"sovereign"}`, http.StatusOK},
		{`{"mode":"sovereign","own_subjects":false}`, http.StatusOK},
		{`{"mode":"sovereign","own_subjects":true}`, http.StatusOK},
		{`{"mode":"sovereign","own_subjects":false}`, http.StatusConflict},
		{`{"mode":"sovereign"}`, http.StatusOK},
	} {
		if resp, b := doJSON(t, "POST", ts.URL+"/configure", devAuth, c.body); resp.StatusCode != c.want {
			t.Fatalf("%s: %d %s, want %d", c.body, resp.StatusCode, b, c.want)
		}
	}
	if cfg := srv.CurrentConfig(); cfg == nil || !cfg.OwnSubjects {
		t.Fatal("own_subjects went off")
	}
}
