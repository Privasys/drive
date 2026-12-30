package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	vsdk "github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/drive/service/internal/vaultmek"
)

const prodVaultBuild = "1c949cf0733cb694a2523c55d681ea0938be35614e057382c1b2900a5a4d42db"

// Whatever way a request asks for a key, its shares go only to a group Drive
// accepts, and the tenant stays on the key it has. The client is the real one;
// it has no vaults to reach, so on a group it accepts it fails later, at the
// first connection.
func TestEveryNewKeyNeedsAGroupDriveAccepts(t *testing.T) {
	const notReached = "no manager identity available"
	recordOf := func(age time.Duration) string {
		return vaultmek.RefJSON(vaultmek.Ref{Handle: user1Handle, MrenclaveHex: prodVaultBuild, Threshold: 2, Audience: "privasys-platform",
			Endpoints: []string{"v0", "v1", "v2", "v3"}, RotatedAt: time.Now().Add(-age).Unix()})
	}
	next, err := vaultmek.NextGeneration(user1Handle)
	if err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))

	callers := map[string]struct {
		record string // the tenant's key record; "" is none
		held   bool   // Drive holds that key
		file   bool   // the tenant holds a file
		path   string
		body   string // %s is the group
		admin  bool
	}{
		"first key":              {path: "/v1/me/tenant/key", body: `{"grant":"g","handle":"` + user1Handle + `","constellation":%s}`},
		"sign-in, key due":       {record: recordOf(40 * 24 * time.Hour), held: true, path: "/v1/me/tenant/key", body: `{"grant":"g","constellation":%s}`},
		"sign-in, another group": {record: recordOf(time.Hour), held: true, path: "/v1/me/tenant/key", body: `{"grant":"g","constellation":%s}`},
		"empty tenant":           {record: recordOf(time.Hour), path: "/v1/me/tenant/key", body: `{"grant":"g","constellation":%s}`},
		"revault":                {record: recordOf(time.Hour), path: "/v1/me/tenant/key/revault", body: `{"grant":"g","handle":"` + next + `","recovered_mek_b64":"` + key + `","constellation":%s}`},
		"re-sweep":               {record: recordOf(time.Hour), held: true, admin: true, path: "/v1/admin/tenant-keys/resweep", body: `{"items":[{"tenant_id":"TENANT","grant":"g","carry":true,"constellation":%s}]}`},
		"organisation key":       {path: "/tools/provision_org_mek", body: `{"grant":"g","handle":"apps.privasys.org/a/org/v1",%s}`},
	}
	groups := map[string]struct {
		build string
		twin  bool // every name leads to the same vault
		want  string
	}{
		"an unknown build":           {build: strings.Repeat("ab", 32), want: "named group not accepted"},
		"one vault under four names": {build: prodVaultBuild, twin: true, want: "named group not accepted"},
		"a group it accepts":         {build: prodVaultBuild, want: notReached},
	}
	for name, c := range callers {
		for gname, g := range groups {
			t.Run(name+"/"+gname, func(t *testing.T) {
				var said bytes.Buffer
				log.SetOutput(io.MultiWriter(&said, os.Stderr))
				defer log.SetOutput(os.Stderr)

				cl := vaultmek.New("", "")
				cl.Identify = func(_ context.Context, ep string) (vsdk.VaultIdentity, error) {
					if g.twin && strings.HasPrefix(ep, "x") {
						ep = "x"
					}
					return vsdk.VaultIdentity{MemberID: ep, BillingID: vsdk.ImplicitBillingID("https://privasys.id", "privasys-platform")}, nil
				}
				var srv *Server
				ts := newFullServer(t, func(s *Server) { s.MEKs = cl; srv = s })
				_, body := doJSON(t, "POST", ts.URL+"/v1/me/tenant", devAuth, "")
				var tenant struct{ ID string }
				if err := json.Unmarshal(body, &tenant); err != nil || tenant.ID == "" {
					t.Fatalf("tenant: %s", body)
				}
				if c.record != "" {
					if ok, err := srv.Store.ReplaceTenantMekRef(context.Background(), tenant.ID, "", c.record); err != nil || !ok {
						t.Fatal(err)
					}
				}
				if c.held {
					cl.Seed(user1Handle, bytes.Repeat([]byte{7}, 32))
				}

				group := `"endpoints":["x0","x1","x2","x3"],"mrenclave":"` + g.build + `","threshold":2`
				if !strings.HasPrefix(c.path, "/tools/") {
					group = "{" + group + "}"
				}
				reqBody := strings.Replace(fmt.Sprintf(c.body, group), "TENANT", tenant.ID, 1)
				req := authedReq(t, "POST", ts.URL+c.path, reqBody)
				if c.admin {
					req = operatorReq(t, "POST", ts.URL+c.path, reqBody)
				}
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				answer, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if !strings.Contains(string(answer)+said.String(), g.want) {
					t.Errorf("%d %s\nlog: %s\nwant %q", resp.StatusCode, answer, said.String(), g.want)
				}
				if got, err := srv.Store.TenantMekRef(context.Background(), tenant.ID); err != nil || !sameKeyRecord(got, c.record) {
					t.Errorf("the tenant's record is now %s, %v", got, err)
				}
				if strings.HasPrefix(name, "sign-in") {
					if resp.StatusCode != http.StatusOK {
						t.Errorf("the sign-in failed: %d %s", resp.StatusCode, answer)
					}
					if f := srv.rotationFailures()[short(tenant.ID)]; !strings.Contains(f.Error, g.want) {
						t.Errorf("the operator's list says %q, want %q", f.Error, g.want)
					}
				}
			})
		}
	}
}

func sameKeyRecord(a, b string) bool {
	if a == "" || b == "" {
		return a == b
	}
	x, xerr := vaultmek.ParseRef(a)
	y, yerr := vaultmek.ParseRef(b)
	return xerr == nil && yerr == nil && x.Handle == y.Handle && x.RotatedAt == y.RotatedAt && x.MrenclaveHex == y.MrenclaveHex
}

// A person's key is not wrapped under an organisation key of another group.
func TestTheOrganisationKeyNeedsAGroupDriveAccepts(t *testing.T) {
	ctx := context.Background()
	f := newOrgMEKs(nil, nil)
	url, srv := orgEscrowedServer(t, f, false)
	_, body := doJSON(t, "POST", url+"/v1/me/tenant", devAuth, "")
	var tenant struct{ ID string }
	if err := json.Unmarshal(body, &tenant); err != nil || tenant.ID == "" {
		t.Fatalf("tenant: %s", body)
	}
	tenantID := tenant.ID
	f.groupErr = vaultmek.ErrGroupNotAccepted
	if err := srv.escrowWrapTenant(ctx, tenantID, bytes.Repeat([]byte{1}, 32), "a"); !errors.Is(err, vaultmek.ErrGroupNotAccepted) {
		t.Fatalf("got %v", err)
	}
	if w, err := srv.Store.TenantEscrowWrap(ctx, tenantID); err != nil || w != "" {
		t.Fatalf("a wrap was stored: %q, %v", w, err)
	}
}

// otherGroupMEKs refuses every group but the one of the key.
type otherGroupMEKs struct{ *renewMEKs }

func (f otherGroupMEKs) Regenerate(ctx context.Context, ref vaultmek.Ref, b vaultmek.Bundle) (vaultmek.Ref, error) {
	if !sameEndpointSet(ref.Endpoints, b.Endpoints) {
		return vaultmek.Ref{}, vaultmek.ErrGroupNotAccepted
	}
	return f.renewMEKs.Regenerate(ctx, ref, b)
}

// A sign-in that names a group Drive does not accept costs nobody their key:
// one that is due is renewed where it is, and the operator can see why.
func TestADueKeyIsRenewedWhereItIsWhenTheNamedGroupIsNotAccepted(t *testing.T) {
	ts, srv := newTestServer(t)
	base := newPerHandleMEKs()
	mek := base.seed(sweepOldHandle)
	fake := otherGroupMEKs{&renewMEKs{recorderMEKs: &recorderMEKs{perHandleMEKs: base}}}
	srv.MEKs = fake
	tenantID := createTenantForSweep(t, ts)
	own := []string{"v0", "v1", "v2"}
	ref := vaultmek.Ref{Handle: sweepOldHandle, Endpoints: own, MrenclaveHex: "00", Threshold: 2}
	if _, err := srv.switchTenantMEK(context.Background(), tenantID, srv.MEK, mek, ref); err != nil {
		t.Fatal(err)
	}
	signIn := func(eps ...string) bool {
		req := &tenantKeyRequest{Grant: "g"}
		req.Constellation.Endpoints, req.Constellation.Mrenclave = eps, "00"
		renewed, _ := srv.maybeRotateTenantKey(context.Background(), tenantID, req)
		return renewed
	}
	noted := func() string { return srv.rotationFailures()[short(tenantID)].Error }

	if !signIn("x0", "x1", "x2") {
		t.Fatal("a due key was not renewed")
	}
	raw, _ := srv.Store.TenantMekRef(context.Background(), tenantID)
	if r, err := vaultmek.ParseRef(raw); err != nil || r.Handle != sweepNewHandle || !sameEndpointSet(r.Endpoints, own) {
		t.Fatalf("on record: %s, %v", raw, err)
	}
	if !strings.Contains(noted(), "named group not accepted") {
		t.Errorf("the operator's list says %q", noted())
	}
	// Not due any more: it stays where it is, and the list still says so.
	if signIn("x0", "x1", "x2") || len(fake.bundles) != 1 || !strings.Contains(noted(), "named group not accepted") {
		t.Errorf("a fresh key: %d renewals, the list says %q", len(fake.bundles), noted())
	}
	// The key's own group is named again.
	if signIn(own...) || noted() != "" {
		t.Errorf("its own group: the list says %q", noted())
	}
}
