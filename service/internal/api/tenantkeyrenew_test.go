package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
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
	ref := vaultmek.Ref{Handle: sweepOldHandle, Endpoints: []string{"v:1"}, MrenclaveHex: "00", Threshold: 1,
		RotatedAt: time.Now().Add(-70 * day).Unix(), Policy: json.RawMessage(`{"principals":{}}`), PolicyVersion: 4}
	if _, err := srv.switchTenantMEK(context.Background(), tenantID, srv.MEK, mek, ref); err != nil {
		t.Fatal(err)
	}
	uploadFileForSweep(t, ts, tenantID, "notes.txt", "still here")

	item := func(more string) string {
		return fmt.Sprintf(`{"items":[{"tenant_id":%q,%s"grant":"g","attestation_token":"t","constellation":{"endpoints":["v:1"],"mrenclave":"00","threshold":1}}]}`, tenantID, more)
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

	stays("a handle in the request", renew(item(`"handle":"`+sweepNewHandle+`",`)), "failed", "handle is not accepted")
	stays("an owner's token", renew(item(`"owner_token":"x",`)), "failed", "owner_token is not accepted")
	stays("no grant", renew(strings.Replace(item(""), `"grant":"g",`, "", 1)), "failed", "are required")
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
			req.Constellation.Endpoints, req.Constellation.Mrenclave = []string{"v:1"}, "00"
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

	// Fresh now: neither the same group nor another makes it due.
	if res := renew(item("")); res.Status != "not_due" {
		t.Errorf("a fresh key: %+v", res)
	}
	if res := renew(strings.Replace(item(""), `"mrenclave":"00"`, `"mrenclave":"11"`, 1)); res.Status != "not_due" {
		t.Errorf("a fresh key, another group: %+v", res)
	}
	if res := renew(beforeUpdate); res.Status != "not_due" {
		t.Errorf("a fresh key, before an update: %+v", res)
	}
	if len(fake.bundles) != 1 || history() != 2 {
		t.Errorf("a key that is not due was touched")
	}
}
