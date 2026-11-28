package api

import (
	"encoding/json"
	"testing"

	"github.com/Privasys/drive/service/internal/vaultmek"
	vsdk "github.com/Privasys/enclave-vaults-client/go/vault"
)

// body is the approval request as the caller sends it to privasys.id.
func body(t *testing.T, handle, audience string, plan *vaultmek.TeesApprovalV2) map[string]json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(approvalRequest(handle, audience, plan))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	return got
}

// The approval request is a binding-2 update_policy_from bound to the exact
// new policy, the policy it replaces, the target, the version replaced and
// the members. There is no other form.
func TestApprovalRequestUpdatePolicyFromBody(t *testing.T) {
	plan := &vaultmek.TeesApprovalV2{
		NewPolicyJSON: json.RawMessage(`{"version":2}`), Target: "cd", PolicyVersion: 3,
		Members:           []string{"m1", "m2"},
		Identities:        []vsdk.VaultIdentity{{MemberID: "m1"}, {MemberID: "m2"}},
		CurrentPolicyJSON: json.RawMessage(`{"version":1}`), ReplacedPD: "ee",
	}
	got := body(t, "h", "aud", plan)
	want := map[string]string{
		"binding_version": `2`, "operation": `"update_policy_from"`, "handle": `"h"`,
		"target": `"cd"`, "policy_version": `3`, "members": `["m1","m2"]`,
		"issuer_index": `0`, "new_policy": `{"version":2}`, "current_policy": `{"version":1}`,
		"audience": `"aud"`,
		"context": `{"app_name":"Privasys Drive","key_type":"Your Drive key","source":"Privasys Drive was updated; approve the new version to keep opening your files.","summary":"Let Privasys Drive open your Drive key with its updated build."}`,
	}
	for k, v := range want {
		if string(got[k]) != v {
			t.Errorf("%s = %s, want %s", k, got[k], v)
		}
	}
	if len(got["member_identities"]) == 0 {
		t.Error("member_identities missing")
	}
	if got["replaced_pd"] != nil {
		t.Error("replaced_pd goes to the vault, not the IdP")
	}
	if got := body(t, "h", "", plan); got["audience"] != nil {
		t.Error("no audience is sent when the key has none")
	}
}

func TestIsApprovalToken(t *testing.T) {
	if !isApprovalToken(testJWT(`{"vault_op":"op"}`)) {
		t.Error("an operation-bound token is an approval token")
	}
	for _, tok := range []string{testJWT(`{"sub":"s"}`), testJWT(`{"vault_op":""}`), "x.y", ""} {
		if isApprovalToken(tok) {
			t.Errorf("%q is not an approval token", tok)
		}
	}
}
