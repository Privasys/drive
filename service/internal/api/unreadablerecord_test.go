package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const aTenantKeyBundle = `{"grant":"g","handle":"apps.privasys.org/9e107d9d52bb4c2e8f257673a955a0d1/data/c6c289e49e9c05b2145860387b73bcb1/mek/v1","constellation":{"endpoints":["v1:1","v2:2"],"mrenclave":"00","attestation_server":"as","threshold":2}}`

// While a tenant's key or bucket record cannot be read, nothing is guessed:
// no content under the instance key or in the instance's bucket, no new key in
// place of the tenant's, no purge. When it reads again, all is as before.
func TestAnUnreadableRecordIsNeverAnEmptyOne(t *testing.T) {
	for _, column := range []string{"mek_ref", "bucket_cred"} {
		t.Run(column, func(t *testing.T) {
			mek := sha256.Sum256([]byte("the tenant's own"))
			var srv *Server
			ts := newFullServer(t, func(s *Server) { s.MEKs = &fakeMEKs{mek: mek[:]}; srv = s })
			_, body := doJSON(t, "POST", ts.URL+"/v1/me/tenant", devAuth, "")
			var tenant struct{ ID string }
			_ = json.Unmarshal(body, &tenant)
			if resp, b := doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", devAuth, aTenantKeyBundle); resp.StatusCode != http.StatusCreated {
				t.Fatalf("key: %d %s", resp.StatusCode, b)
			}
			uploadFileForSweep(t, ts, tenant.ID, "kept.txt", "kept")
			ref, err := srv.Store.TenantMekRef(context.Background(), tenant.ID)
			if err != nil || ref == "" {
				t.Fatal(ref, err)
			}

			rename := func(from, to string) {
				t.Helper()
				if _, err := srv.Store.DB.Exec(fmt.Sprintf("ALTER TABLE tenants RENAME COLUMN %s TO %s", from, to)); err != nil {
					t.Fatal(err)
				}
			}
			rename(column, "unreadable")
			calls := []struct{ method, path, auth, body string }{
				{"POST", "/v1/tenants/" + tenant.ID + "/files?name=new.txt&mime=text/plain", devAuth, "new"},
				{"POST", "/v1/tenants/" + tenant.ID + "/exports", devAuth, ""},
			}
			if column == "mek_ref" {
				calls = append(calls, []struct{ method, path, auth, body string }{
					{"POST", "/v1/me/tenant/key", devAuth, aTenantKeyBundle},
					{"POST", "/v1/me/tenant/key/revault", devAuth, aTenantKeyBundle},
					{"POST", "/tools/rearm_tenant_key", devAuth, aTenantKeyBundle},
				}...)
			}
			for _, c := range calls {
				resp, b := doJSON(t, c.method, ts.URL+c.path, c.auth, c.body)
				if resp.StatusCode < 500 {
					t.Errorf("%s: %d %s", c.path, resp.StatusCode, b)
				}
			}
			if column == "mek_ref" {
				code, b := doReq(t, operatorReq(t, "POST", ts.URL+"/tools/purge_tenant",
					fmt.Sprintf(`{"tenant_id":"%s","reason":"test"}`, tenant.ID)))
				if code < 500 {
					t.Errorf("purge: %d %s", code, b)
				}
			}
			rename("unreadable", column)

			if now, err := srv.Store.TenantMekRef(context.Background(), tenant.ID); err != nil || now != ref {
				t.Errorf("the key record changed: %v", err)
			}
			kids, err := srv.Store.ListChildren(context.Background(), tenant.ID, "")
			if err != nil || len(kids) != 1 {
				t.Fatalf("%d files, %v", len(kids), err)
			}
			if got := readFileForSweep(t, ts, tenant.ID, "kept.txt"); got != "kept" {
				t.Errorf("read %q", got)
			}
		})
	}
}

// A tenant with its own bucket never writes to the instance's, even where no
// vault client can open the credential.
func TestOwnBucketWithoutAVaultClientIsAnError(t *testing.T) {
	_, srv := newTestServer(t)
	ts := httptest.NewServer(srv.Handler(""))
	t.Cleanup(ts.Close)
	_, body := doJSON(t, "POST", ts.URL+"/v1/tenants", devAuth, `{"kind":"user","name":"x"}`)
	var tenant struct{ ID string }
	_ = json.Unmarshal(body, &tenant)
	if err := srv.Store.SetTenantBucketCred(context.Background(), tenant.ID, `{"content_type":"gcs-sa-json"}`); err != nil {
		t.Fatal(err)
	}
	_, err := srv.backendFor(context.Background(), tenant.ID)
	if err == nil || !strings.Contains(err.Error(), "own bucket") {
		t.Fatalf("got %v", err)
	}
}
