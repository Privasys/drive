package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Privasys/drive/service/internal/vaultmek"
)

// renewMEKs re-creates a key at its next handle, and keeps the bundles.
type renewMEKs struct {
	*recorderMEKs
	bundles []vaultmek.Bundle
	err     error
	during  func() // runs while the vaults are being written
}

func (f *renewMEKs) Regenerate(_ context.Context, ref vaultmek.Ref, b vaultmek.Bundle) (vaultmek.Ref, error) {
	f.bundles = append(f.bundles, b)
	if f.during != nil {
		f.during()
	}
	if f.err != nil {
		return vaultmek.Ref{}, f.err
	}
	next, err := vaultmek.NextGeneration(ref.Handle)
	if err != nil {
		return vaultmek.Ref{}, err
	}
	f.mu.Lock()
	f.keys[next] = f.keys[ref.Handle]
	f.mu.Unlock()
	return vaultmek.Ref{Handle: next, Endpoints: b.Endpoints, MrenclaveHex: b.MrenclaveHex, Threshold: b.Threshold,
		RotatedAt: time.Now().Unix(), Policy: json.RawMessage(`{"principals":{}}`), PolicyVersion: 4}, nil
}

func TestTheOperatorRenewsAKeyItsOwnerDoesNot(t *testing.T) {
	ts, srv := newTestServer(t)
	base := newPerHandleMEKs()
	mek := base.seed(sweepOldHandle)
	fake := &renewMEKs{recorderMEKs: &recorderMEKs{perHandleMEKs: base}}
	srv.MEKs = fake
	tenantID := createTenantForSweep(t, ts)
	const day = 24 * time.Hour
	ref := vaultmek.Ref{Handle: sweepOldHandle, Endpoints: []string{"v:1", "v:2", "v:3"}, MrenclaveHex: "00", Threshold: 2,
		AttServer: "https://as", Audience: "vaults", Issuer: "https://idp",
		RotatedAt: time.Now().Add(-70 * day).Unix(), Policy: json.RawMessage(`{"principals":{}}`), PolicyVersion: 4}
	if _, err := srv.switchTenantMEK(context.Background(), tenantID, srv.MEK, mek, ref); err != nil {
		t.Fatal(err)
	}
	uploadFileForSweep(t, ts, tenantID, "notes.txt", "still here")

	item := func(more string) string {
		return fmt.Sprintf(`{"items":[{"tenant_id":%q,%s"grant":"g","attestation_token":"t"}]}`, tenantID, more)
	}
	renew := func(body string) tenantKeyRenewResult {
		t.Helper()
		resp, err := http.DefaultClient.Do(operatorReq(t, "POST", ts.URL+"/v1/admin/tenant-keys/renew", body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out struct {
			Results []tenantKeyRenewResult `json:"results"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != http.StatusOK || len(out.Results) != 1 {
			t.Fatalf("renew: %d %+v %v", resp.StatusCode, out, err)
		}
		return out.Results[0]
	}
	onRecord := func() vaultmek.Ref {
		t.Helper()
		raw, err := srv.Store.TenantMekRef(context.Background(), tenantID)
		if err != nil {
			t.Fatal(err)
		}
		r, err := vaultmek.ParseRef(raw)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	history := func() int {
		t.Helper()
		rows, err := srv.Store.ListAudit(context.Background(), tenantID, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, r := range rows {
			if r.Event == auditKeyRenewedByOperator {
				n++
			}
		}
		return n
	}
	stays := func(name string, res tenantKeyRenewResult, status, why string) {
		t.Helper()
		if res.Status != status || !strings.Contains(res.Error, why) {
			t.Errorf("%s: %+v, want %s %q", name, res, status, why)
		}
		if r := onRecord(); r.Handle != sweepOldHandle || history() != 0 {
			t.Errorf("%s: the tenant moved to %s, %d entries", name, r.Handle, history())
		}
	}

	// The key is due, and the request says more than a tenant and a grant.
	// Refused with no vault client at all: no vault is asked.
	srv.MEKs = nil
	for name, more := range map[string]string{
		"a handle":           `"handle":"` + sweepNewHandle + `",`,
		"an owner's token":   `"owner_token":"x",`,
		"another mrenclave":  `"constellation":{"endpoints":["v:1","v:2","v:3"],"mrenclave":"11","threshold":2},`,
		"another endpoint":   `"constellation":{"endpoints":["v:1","v:2","x:9"],"mrenclave":"00","threshold":2},`,
		"threshold 1":        `"constellation":{"endpoints":["v:1","v:2","v:3"],"mrenclave":"00","threshold":1},`,
		"its own vaults":     `"constellation":{"endpoints":["v:1","v:2","v:3"],"mrenclave":"00","threshold":2},`,
		"an endpoint beside": `"endpoints":["x:9"],`,
	} {
		resp, err := http.DefaultClient.Do(operatorReq(t, "POST", ts.URL+"/v1/admin/tenant-keys/renew", item(more)))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || onRecord().Handle != sweepOldHandle || history() != 0 {
			t.Errorf("%s in the request: %d, the tenant is on %s", name, resp.StatusCode, onRecord().Handle)
		}
	}
	srv.MEKs = fake
	stays("no grant", renew(strings.Replace(item(""), `"grant":"g",`, "", 1)), "failed", "grant is required")
	if len(fake.bundles) != 0 {
		t.Fatal("a refused request reached the vaults")
	}

	base.loadErrFor = sweepOldHandle
	stays("the current key cannot be read", renew(item("")), "failed", "load the current key")
	base.loadErrFor = ""
	fake.err = errors.New("v1: connection refused")
	stays("a vault is down", renew(item("")), "failed", "connection refused")
	fake.err = nil
	base.vaultErrFor = sweepNewHandle
	stays("the new key is not served", renew(item("")), "failed", "read back")
	base.vaultErrFor = ""
	fake.other = map[string]string{sweepNewHandle: `{"principals":{"tees":["more"]}}`}
	stays("another policy on the new key", renew(item("")), "failed", "is not the one of")
	fake.other = nil
	for _, b := range fake.bundles {
		if b.CarryFrom == nil || b.CarryFrom.Handle != sweepOldHandle {
			t.Fatal("a renewal by the operator did not carry the key's policy")
		}
		b.CarryFrom = nil
		if want := (vaultmek.Bundle{Grant: "g", AttToken: "t", Endpoints: ref.Endpoints, MrenclaveHex: "00", Threshold: 2,
			AttServer: "https://as", Audience: "vaults", Issuer: "https://idp"}); !reflect.DeepEqual(b, want) {
			t.Fatalf("a renewal by the operator goes to %+v, want the group on record", b)
		}
	}

	// The person approves something on the key meanwhile: their change wins.
	fake.during = func() {
		if _, err := srv.changeKeyRecord(context.Background(), tenantID, "", func(r *vaultmek.Ref) error { r.PolicyVersion = 5; return nil }); err != nil {
			t.Error(err)
		}
	}
	stays("the policy changed meanwhile", renew(item("")), "failed", "policy changed during")
	fake.during = nil

	// The person signs in while the operator renews: they do not wait, their
	// token is kept on the record, and there is one renewal.
	fake.bundles = nil
	fake.during = func() {
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			if h, _, err := srv.rearmTenantKey(context.Background(), tenantID, vaultmek.RefJSON(ref), "person"); err != nil || h != sweepOldHandle {
				t.Errorf("sign-in during the renewal: %s, %v", h, err)
			}
			req := &tenantKeyRequest{Grant: "person"}
			req.Constellation.Endpoints, req.Constellation.Mrenclave = ref.Endpoints, "00"
			if rotated, _ := srv.maybeRotateTenantKey(context.Background(), tenantID, req); rotated {
				t.Error("the sign-in renewed the key too")
			}
		}()
		wg.Wait()
	}
	res := renew(item(""))
	fake.during = nil
	if res.Status != "renewed" || res.From != sweepOldHandle || res.Handle != sweepNewHandle || res.Error != "" {
		t.Fatalf("renewal: %+v", res)
	}
	if r := onRecord(); r.Handle != sweepNewHandle || r.RotatedAt == 0 || len(fake.bundles) != 1 {
		t.Fatalf("on record: %+v, %d renewals", r, len(fake.bundles))
	}
	if history() != 1 {
		t.Errorf("%d entries in the person's history, want 1", history())
	}
	// The person's own view of it, as Drive's website asks for it.
	hr, err := http.DefaultClient.Do(authedReq(t, "GET", ts.URL+"/v1/tenants/"+tenantID+"/audit?event="+auditKeyRenewedByOperator, ""))
	if err != nil {
		t.Fatal(err)
	}
	var seen struct {
		Audit []struct {
			Event string    `json:"event"`
			At    time.Time `json:"at"`
		} `json:"audit"`
	}
	err = json.NewDecoder(hr.Body).Decode(&seen)
	hr.Body.Close()
	if err != nil || len(seen.Audit) != 1 || seen.Audit[0].Event != auditKeyRenewedByOperator || time.Since(seen.Audit[0].At).Abs() > time.Hour {
		t.Errorf("the person sees %+v, %v", seen, err)
	}
	if m := keyRenewedMessage(tenantID); m["kind"] != "reminder" || m["path"] != "/#security/"+tenantID || len(m) != 2 {
		t.Errorf("message: %v", m)
	}
	if got, _ := base.Load(context.Background(), onRecord()); string(got) != string(mek) {
		t.Error("it is another key: a copy the person exported would no longer open their files")
	}
	if got := readFileForSweep(t, ts, tenantID, "notes.txt"); got != "still here" {
		t.Errorf("content after the renewal: %q", got)
	}

	// Before a platform update a key is renewed long before it is due, under
	// every other condition, and never twice in a week.
	beforeUpdate := strings.Replace(item(""), `{"items"`, `{"before_platform_update":true,"items"`, 1)
	aged := func(d time.Duration) {
		t.Helper()
		if _, err := srv.changeKeyRecord(context.Background(), tenantID, "", func(r *vaultmek.Ref) error { r.RotatedAt = time.Now().Add(-d).Unix(); return nil }); err != nil {
			t.Fatal(err)
		}
	}
	aged(6 * day)
	if res := renew(beforeUpdate); res.Status != "not_due" || history() != 1 {
		t.Errorf("before an update, a key 6 days old: %+v", res)
	}
	aged(8 * day)
	if res := renew(item("")); res.Status != "not_due" {
		t.Errorf("without the option, a key 8 days old: %+v", res)
	}
	third, _ := vaultmek.NextGeneration(sweepNewHandle)
	fake.other = map[string]string{third: `{"principals":{"tees":["more"]}}`}
	if res := renew(beforeUpdate); res.Status != "failed" || onRecord().Handle != sweepNewHandle || history() != 1 {
		t.Errorf("before an update, another policy: %+v", res)
	}
	fake.other, fake.bundles = nil, nil
	if res := renew(beforeUpdate); res.Status != "renewed" || onRecord().Handle != third || fake.bundles[0].CarryFrom == nil {
		t.Errorf("before an update, a key 8 days old: %+v", res)
	}
	if rows, err := srv.Store.LatestAudit(context.Background(), tenantID, auditKeyRenewedByOperator, 0); err != nil || len(rows) != 2 || rows[0].Detail != renewedBeforeUpdate || rows[1].Detail != renewedBeforeItEnded {
		t.Errorf("history: %+v, %v", rows, err)
	}

	// Fresh now.
	if res := renew(item("")); res.Status != "not_due" {
		t.Errorf("a fresh key: %+v", res)
	}
	if res := renew(beforeUpdate); res.Status != "not_due" {
		t.Errorf("a fresh key, before an update: %+v", res)
	}
	if len(fake.bundles) != 1 || history() != 2 {
		t.Errorf("a key that is not due was touched")
	}
}

// A renewal by the person's own client keeps the key's policy as strictly as
// the operator's, and both leave out the vaults that are marked as lost, within
// the limits of a group.
func TestARenewalKeepsThePolicyAndLeavesLostVaultsOut(t *testing.T) {
	four := []string{"v:1", "v:2", "v:3", "v:4"}
	for name, c := range map[string]struct {
		named []string // the group in the request
		lost  []string
		fresh bool     // the key is not due
		other bool     // the new key holds another policy
		on    []string // where the key is afterwards; nil when it stays
		says  string
	}{
		"its own group":                       {named: four, on: four},
		"another policy on the new key":       {named: four, other: true, says: "is not the one of"},
		"one lost, still named":               {named: four, lost: four[3:], on: four[:3]},
		"one lost, no longer named":           {named: four[:3], lost: four[3:], on: four[:3]},
		"one lost, not due":                   {named: four[:3], lost: four[3:], fresh: true},
		"one lost, to another group":          {named: []string{"x:1", "x:2", "x:3"}, lost: four[3:], fresh: true, on: []string{"x:1", "x:2", "x:3"}},
		"two lost: half is not enough":        {named: four, lost: four[2:], says: "too few of this key's vaults"},
		"a lost vault that is not of the key": {named: four, lost: []string{"y:1"}, on: four},
	} {
		for _, byOperator := range []bool{false, true} {
			if byOperator && c.fresh {
				continue // it moves no key, and asks for one that is due
			}
			t.Run(fmt.Sprintf("%s/operator %t", name, byOperator), func(t *testing.T) {
				ts, srv := newTestServer(t)
				base := newPerHandleMEKs()
				mek := base.seed(sweepOldHandle)
				fake := &renewMEKs{recorderMEKs: &recorderMEKs{perHandleMEKs: base}}
				if c.other {
					fake.other = map[string]string{sweepNewHandle: `{"principals":{"tees":["more"]}}`}
				}
				srv.MEKs = fake
				tenantID := createTenantForSweep(t, ts)
				ref := vaultmek.Ref{Handle: sweepOldHandle, Endpoints: four, MrenclaveHex: "00", Threshold: 2,
					Policy: json.RawMessage(`{"principals":{}}`), PolicyVersion: 4}
				if c.fresh {
					ref.RotatedAt = time.Now().Unix()
				}
				if _, err := srv.switchTenantMEK(context.Background(), tenantID, srv.MEK, mek, ref); err != nil {
					t.Fatal(err)
				}
				said := ""
				if byOperator {
					said = srv.renewByOperator(context.Background(), tenantKeyRenewItem{TenantID: tenantID, Grant: "g", LostEndpoints: c.lost}, "op", false).Error
				} else {
					req := &tenantKeyRequest{Grant: "g", LostEndpoints: c.lost}
					req.Constellation.Endpoints, req.Constellation.Mrenclave, req.Constellation.Threshold = c.named, "00", 2
					srv.maybeRotateTenantKey(context.Background(), tenantID, req)
					said = srv.rotationFailures()[short(tenantID)].Error
				}
				if !strings.Contains(said, c.says) || (c.says == "") != (said == "") {
					t.Errorf("it says %q, want %q", said, c.says)
				}
				raw, _ := srv.Store.TenantMekRef(context.Background(), tenantID)
				got, err := vaultmek.ParseRef(raw)
				if err != nil {
					t.Fatal(err)
				}
				want, handle := c.on, sweepNewHandle
				if want == nil {
					want, handle = four, sweepOldHandle
				}
				if got.Handle != handle || !reflect.DeepEqual(got.Endpoints, want) {
					t.Errorf("the key is %s on %v, want %s on %v", got.Handle, got.Endpoints, handle, want)
				}
				stay, _ := vaultmek.Leaving(four, c.lost)
				for _, b := range fake.bundles {
					if b.CarryFrom == nil || b.CarryFrom.Handle != sweepOldHandle || !reflect.DeepEqual(b.CarryFrom.Endpoints, stay) {
						t.Errorf("the policy is taken from %+v, want the key's own on %v", b.CarryFrom, stay)
					}
				}
			})
		}
	}
}

// Drive tells a client that brought no grant that the key is due; one that
// brings a grant has it renewed, and is not told again.
func TestAClientIsToldThatTheKeyIsDue(t *testing.T) {
	ts, srv := newTestServer(t)
	base := newPerHandleMEKs()
	mek := base.seed(sweepOldHandle)
	fake := &renewMEKs{recorderMEKs: &recorderMEKs{perHandleMEKs: base}}
	srv.MEKs = fake
	tenantID := createTenantForSweep(t, ts)
	ref := vaultmek.Ref{Handle: sweepOldHandle, Endpoints: []string{"v:1", "v:2", "v:3"}, MrenclaveHex: "00", Threshold: 2,
		RotatedAt: time.Now().Unix()}
	if _, err := srv.switchTenantMEK(context.Background(), tenantID, srv.MEK, mek, ref); err != nil {
		t.Fatal(err)
	}
	expect := func(name, body string, due bool, handle string) {
		t.Helper()
		resp, b := doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", devAuth, body)
		if resp.StatusCode != http.StatusOK || strings.Contains(string(b), `"renewal_due":true`) != due || !strings.Contains(string(b), handle) {
			t.Errorf("%s: %d %s, want due %t on %s", name, resp.StatusCode, b, due, handle)
		}
	}
	const grant = `{"grant":"g","constellation":{"endpoints":["v:1","v:2","v:3"],"mrenclave":"00","threshold":2}}`
	expect("a fresh key", `{}`, false, sweepOldHandle)
	if _, err := srv.changeKeyRecord(context.Background(), tenantID, "", func(r *vaultmek.Ref) error {
		r.RotatedAt = time.Now().Add(-31 * 24 * time.Hour).Unix()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	expect("a due key", `{}`, true, sweepOldHandle)
	fake.err = errors.New("a vault is down")
	expect("a renewal that fails", grant, true, sweepOldHandle)
	fake.err = nil
	expect("a renewal", grant, false, sweepNewHandle)
	expect("renewed", `{}`, false, sweepNewHandle)
}
