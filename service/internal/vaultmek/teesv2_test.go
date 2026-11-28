package vaultmek

import (
	"errors"
	"strings"
	"testing"

	vsdk "github.com/Privasys/enclave-vaults-client/go/vault"
)

func TestNeedsBindingV2(t *testing.T) {
	v2 := vsdk.Condition{OidcStepUp: &vsdk.OidcStepUpCond{RequiredAmr: []string{"webauthn"}, OperationBound: true, Binding: 2}}
	v1 := vsdk.Condition{OidcStepUp: &vsdk.OidcStepUpCond{RequiredAmr: []string{"webauthn"}, OperationBound: true}}
	owner := []vsdk.PrincipalRef{{Owner: true}}
	cases := []struct {
		name string
		ops  []vsdk.OperationRule
		want bool
	}{
		{"today's key: update without approval", []vsdk.OperationRule{{Ops: []vsdk.Operation{vsdk.OpDeleteKey, vsdk.OpUpdatePolicy}, Principals: owner}}, false},
		{"v1 step-up on update", []vsdk.OperationRule{{Ops: []vsdk.Operation{vsdk.OpUpdatePolicy}, Principals: owner, Requires: []vsdk.Condition{v1}}}, false},
		{"v2 only on export", []vsdk.OperationRule{{Ops: []vsdk.Operation{vsdk.OpExportKey}, Principals: owner, Requires: []vsdk.Condition{v2}}}, false},
		{"v2 on update", []vsdk.OperationRule{{Ops: []vsdk.Operation{vsdk.OpDeleteKey, vsdk.OpUpdatePolicy}, Principals: owner, Requires: []vsdk.Condition{v2}}}, true},
	}
	for _, c := range cases {
		if got := NeedsBindingV2(vsdk.KeyPolicy{Operations: c.ops}); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// A key whose vaults do not all list update-policy-from-v1 gets no plan:
// Drive sends no other form of rule change, so the approval fails closed.
func TestUpdateFromBindingNeedsEveryMember(t *testing.T) {
	cur := strings.Repeat("a", 64)
	next := strings.Repeat("b", 64)
	from := vsdk.VaultIdentity{MemberID: "B2", Capabilities: []string{vsdk.CapabilityUpdatePolicyFrom}}
	old := vsdk.VaultIdentity{MemberID: "a1", Capabilities: []string{"generations-v1"}}
	for name, ids := range map[string][]vsdk.VaultIdentity{
		"one member without it":  {from, old},
		"no capabilities at all": {{MemberID: "a1"}},
	} {
		if _, _, err := updateFromBinding(ids, cur, next); !errors.Is(err, ErrNoUpdateFrom) {
			t.Errorf("%s: want ErrNoUpdateFrom, got %v", name, err)
		}
	}
	if _, _, err := updateFromBinding(nil, cur, next); err == nil || errors.Is(err, ErrNoUpdateFrom) {
		t.Errorf("no vaults: want a distinct error, got %v", err)
	}

	other := vsdk.VaultIdentity{MemberID: "A1", Capabilities: []string{vsdk.CapabilityUpdatePolicyFrom}}
	members, target, err := updateFromBinding([]vsdk.VaultIdentity{from, other}, cur, next)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(members, ",") != "a1,b2" {
		t.Errorf("members %v, want lower-case and sorted", members)
	}
	want, _ := vsdk.UpdatePolicyFromTarget(cur, next)
	if target != want || target == next {
		t.Errorf("target %q is not the update_policy_from target %q", target, want)
	}
}
