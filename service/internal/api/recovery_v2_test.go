package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Privasys/drive/service/internal/store"
)

// The app_recovery vector shared with privasys.id and the wallet.
var recoveryVector = struct {
	appID, approver, nonce string
	exp                    int64
	rec                    store.Recovery
	target, text, vaultOp  string
	longerVaultOp          string // the same recovery with ttl_seconds 86400
}{
	appID: "0123456789abcdef0123456789abcdef", approver: "test-subject-1",
	nonce: "BQUFBQUFBQUFBQUFBQUFBQ", exp: 1764000600,
	rec: store.Recovery{
		ID: "3f2a6c1e-8b4d-4e2a-9c1f-0a1b2c3d4e5f", TenantID: "6b1d0f3e-2c4a-4f5b-8e7d-9a0b1c2d3e4f",
		GranteeSub: "test-subject-2", TTLSeconds: 3600, Reason: "Owner lost every phone",
	},
	target: "f7e1e9a8fb365a16662541789ccbfaf442831c2bb1c93e925b19b567c685018c",
	text: "privasys-vault-approval/v2\n0\napp_recovery\napp:0123456789abcdef0123456789abcdef:recover:3f2a6c1e-8b4d-4e2a-9c1f-0a1b2c3d4e5f\n" +
		"f7e1e9a8fb365a16662541789ccbfaf442831c2bb1c93e925b19b567c685018c\n0\noidc:0:test-subject-1\n-\nBQUFBQUFBQUFBQUFBQUFBQ\n1764000600",
	vaultOp:       "UVyCbMtoSyI-nbwKiPFfLN7qgvx8DRKUtx-mfQaIXIU",
	longerVaultOp: "pYBIchjI3BqCu1C7QMy1WhdDK6ohr-C3nYQhR6weYAw",
}

func TestRecoveryApprovalV2Vector(t *testing.T) {
	v := recoveryVector
	rec := v.rec
	if got := recoveryTarget(&rec); got != v.target {
		t.Fatalf("target %s, want %s", got, v.target)
	}
	text, err := recoveryApprovalText(v.appID, &rec, v.approver, v.nonce, v.exp)
	if err != nil || text != v.text {
		t.Fatalf("text %q (%v), want %q", text, err, v.text)
	}
	op, err := recoveryBindingV2(v.appID, &rec, v.approver, v.nonce, v.exp)
	if err != nil || op != v.vaultOp {
		t.Fatalf("vault_op %s (%v), want %s", op, err, v.vaultOp)
	}

	// The same recovery with a longer grant must not match: the target
	// binds what the recovery installs.
	longer := v.rec
	longer.TTLSeconds = 86400
	op, _ = recoveryBindingV2(v.appID, &longer, v.approver, v.nonce, v.exp)
	if op == v.vaultOp || op != v.longerVaultOp {
		t.Fatalf("a longer grant gave %s; want %s, never %s", op, v.longerVaultOp, v.vaultOp)
	}

	// Another grantee, tenant or reason changes the binding too.
	for name, mutate := range map[string]func(*store.Recovery){
		"grantee": func(r *store.Recovery) { r.GranteeSub = "test-subject-3" },
		"tenant":  func(r *store.Recovery) { r.TenantID = "7b1d0f3e-2c4a-4f5b-8e7d-9a0b1c2d3e4f" },
		"reason":  func(r *store.Recovery) { r.Reason = "Something else" },
	} {
		r := v.rec
		mutate(&r)
		if op, _ := recoveryBindingV2(v.appID, &r, v.approver, v.nonce, v.exp); op == v.vaultOp {
			t.Errorf("another %s matched the vector's approval", name)
		}
	}
}

// Every line is refused when empty or holding a line break, so no value can
// add or shift a line of the approval text.
func TestRecoveryApprovalV2RefusesBadLines(t *testing.T) {
	v := recoveryVector
	for name, c := range map[string]struct {
		appID, sub, nonce string
		exp               int64
		mutate            func(*store.Recovery)
	}{
		"empty approver":       {v.appID, "", v.nonce, v.exp, nil},
		"approver with a line": {v.appID, "a\noidc:0:b", v.nonce, v.exp, nil},
		"nonce with a CR":      {v.appID, v.approver, "n\r", v.exp, nil},
		"empty nonce":          {v.appID, v.approver, "", v.exp, nil},
		"empty app id":         {"", v.approver, v.nonce, v.exp, nil},
		"no expiry":            {v.appID, v.approver, v.nonce, 0, nil},
		"recovery id line":     {v.appID, v.approver, v.nonce, v.exp, func(r *store.Recovery) { r.ID += "\n0" }},
		"empty grantee":        {v.appID, v.approver, v.nonce, v.exp, func(r *store.Recovery) { r.GranteeSub = "" }},
		"tenant with a line":   {v.appID, v.approver, v.nonce, v.exp, func(r *store.Recovery) { r.TenantID = "t\n" }},
	} {
		r := v.rec
		if c.mutate != nil {
			c.mutate(&r)
		}
		if _, err := recoveryApprovalText(c.appID, &r, c.sub, c.nonce, c.exp); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The reason is free text: it enters the hash only, so a line break in
	// it is fine and stays out of the text.
	r := v.rec
	r.Reason = "line one\nline two"
	text, err := recoveryApprovalText(v.appID, &r, v.approver, v.nonce, v.exp)
	if err != nil || strings.Contains(text, "line one") {
		t.Fatalf("free-text reason: %v %q", err, text)
	}
}

// A reason the approver's card cannot show (a line break, or more than 500
// bytes) is refused when the recovery is filed, as is a grantee with a line
// break; a one-line reason of exactly 500 bytes is filed.
func TestRecoveryRequestRefusesUnshowableReason(t *testing.T) {
	url, _ := escrowedServer(t,
		`{"issuer":"https://acme.example","quorum":1,"approvers":["appr-a"],"requesters":["req-1"]}`)
	_, body := doJSON(t, "POST", url+"/v1/me/tenant", devAuth, "")
	var tenant struct{ ID string }
	_ = json.Unmarshal(body, &tenant)
	resp, body := doJSON(t, "POST", url+"/v1/me/tenant/key", devAuth,
		`{"grant":"g","handle":"apps.privasys.org/9e107d9d52bb4c2e8f257673a955a0d1/data/c6c289e49e9c05b2145860387b73bcb1/mek/v1","constellation":{"endpoints":["v:1"],"mrenclave":"00","attestation_server":"as","threshold":1}}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("provision: %d %s", resp.StatusCode, body)
	}
	file := func(reason, grantee string) int {
		b, _ := json.Marshal(map[string]any{"tenant_id": tenant.ID, "reason": reason, "grantee_sub": grantee, "ttl_seconds": 3600})
		resp, _ := doJSON(t, "POST", url+"/tools/request_recovery", "Bearer dev:req-1:rq@x", string(b))
		return resp.StatusCode
	}
	for name, c := range map[string][2]string{
		"reason with a line break": {"legal hold\n42", "rescuer"},
		"reason with a CR":         {"legal hold\r42", "rescuer"},
		"reason of 501 bytes":      {strings.Repeat("a", 501), "rescuer"},
		"grantee with a line":      {"legal hold 42", "rescuer\nother"},
		"grantee of 257 bytes":     {"legal hold 42", strings.Repeat("g", 257)},
	} {
		if code := file(c[0], c[1]); code != http.StatusBadRequest {
			t.Errorf("%s: want 400, got %d", name, code)
		}
	}
	if code := file(strings.Repeat("a", 500), "rescuer"); code != http.StatusOK {
		t.Fatalf("a 500-byte one-line reason: want 200, got %d", code)
	}
	if code := file("legal hold 43", strings.Repeat("g", 256)); code != http.StatusOK {
		t.Fatalf("a 256-byte grantee: want 200, got %d", code)
	}
}
