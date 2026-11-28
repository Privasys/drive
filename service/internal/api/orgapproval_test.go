package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Privasys/drive/service/internal/config"
	"github.com/Privasys/drive/service/internal/vaultmek"
)

// orgMEKs is a binding-2 org key: the plan comes from v2MEKs, and after an
// approval its vaults hold stored.
type orgMEKs struct {
	*v2MEKs
	stored  json.RawMessage
	readErr error
}

func (f *orgMEKs) ReadStoredPolicy(context.Context, vaultmek.Ref) (json.RawMessage, uint32, error) {
	if f.readErr != nil {
		return nil, 0, f.readErr
	}
	return f.stored, 4, nil
}

const orgApproveURL = "/tools/approve_org_mek_measurement"

func orgRef() string {
	return vaultmek.RefJSON(vaultmek.Ref{
		Handle: "apps.privasys.org/x/org/mek/v1", Endpoints: []string{"v1:1"}, MrenclaveHex: "00",
		AttServer: "as", Threshold: 1, Audience: "aud",
		Policy: json.RawMessage(`{"v":1}`), PolicyVersion: 3,
	})
}

// orgEscrowedServer runs an escrowed instance whose org key is f's, with the
// approval switch as given.
func orgEscrowedServer(t *testing.T, f MEKProvider, accept bool) (string, *Server) {
	t.Helper()
	var srv *Server
	ts := newFullServer(t, func(s *Server) {
		s.MEKs = f
		s.InstallConfig(&config.Config{
			Mode: config.ModeEscrowed, OrgMEKRef: orgRef(), AcceptApprovalTokens: accept,
		})
		srv = s
	})
	return ts.URL, srv
}

func newOrgMEKs(plan *vaultmek.TeesApprovalV2, prepErr error) *orgMEKs {
	mek := sha256.Sum256([]byte("org-mek"))
	return &orgMEKs{
		v2MEKs: &v2MEKs{fakeMEKs: &fakeMEKs{mek: mek[:]}, plan: plan, prepErr: prepErr},
		stored: json.RawMessage(`{"v":2}`),
	}
}

func orgPlan() *vaultmek.TeesApprovalV2 {
	return &vaultmek.TeesApprovalV2{
		NewPolicyJSON: json.RawMessage(`{"v":2}`), Target: "cd", PolicyVersion: 3,
		Members: []string{"m1"}, CurrentPolicyJSON: json.RawMessage(`{"v":1}`), ReplacedPD: "ee",
	}
}

// TestOrgApprovalTwoStep: the first call describes the update_policy_from
// for the org key's owner to approve and sends nothing; the second sends the
// update with the approval token alone (never the caller's bearer) and
// records the policy the vaults now hold on org_mek_ref.
func TestOrgApprovalTwoStep(t *testing.T) {
	fake := newOrgMEKs(orgPlan(), nil)
	url, srv := orgEscrowedServer(t, fake, true)

	resp, body := doJSON(t, "POST", url+orgApproveURL, devAuth, `{"grant":"fresh"}`)
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(body), "owner_approval_required") {
		t.Fatalf("step 1: %d %s", resp.StatusCode, body)
	}
	var step1 struct{ Approval map[string]json.RawMessage }
	if err := json.Unmarshal(body, &step1); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"operation": `"update_policy_from"`, "binding_version": `2`, "handle": `"apps.privasys.org/x/org/mek/v1"`,
		"audience": `"aud"`, "current_policy": `{"v":1}`, "new_policy": `{"v":2}`,
	} {
		if string(step1.Approval[k]) != v {
			t.Errorf("approval %s = %s, want %s", k, step1.Approval[k], v)
		}
	}
	if !strings.Contains(string(step1.Approval["context"]), "organisation") {
		t.Errorf("the card must name the organisation's key: %s", step1.Approval["context"])
	}
	if len(fake.v2sent) != 0 {
		t.Fatal("an update was sent before the approval")
	}

	approval := testJWT(`{"vault_op":"op-org"}`)
	resp, body = doJSON(t, "POST", url+orgApproveURL, devAuth, `{"grant":"fresh","approval_token":"`+approval+`"}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"policy_recorded":true`) {
		t.Fatalf("step 2: %d %s", resp.StatusCode, body)
	}
	if len(fake.v2sent) != 1 || fake.v2sent[0] != approval {
		t.Fatalf("sent %v, want the approval token alone", fake.v2sent)
	}
	got, err := vaultmek.ParseRef(srv.CurrentConfig().OrgMEKRef)
	if err != nil || string(got.Policy) != `{"v":2}` || got.PolicyVersion != 4 || got.Handle != "apps.privasys.org/x/org/mek/v1" {
		t.Fatalf("org_mek_ref after the approval: %+v %v", got, err)
	}
}

// TestOrgApprovalFailsClosed: every way the plan or the token falls short
// answers without an approval request where none is due, and nothing is
// sent to the vaults.
func TestOrgApprovalFailsClosed(t *testing.T) {
	token := testJWT(`{"vault_op":"op"}`)
	cases := []struct {
		name    string
		plan    *vaultmek.TeesApprovalV2
		prepErr error
		accept  bool
		req     string
		code    int
		want    string
	}{
		{"vault lacks update-policy-from-v1", nil, fmt.Errorf("plan: %w", vaultmek.ErrNoUpdateFrom), true,
			`{"grant":"fresh","approval_token":"` + token + `"}`, http.StatusBadGateway, "update_policy_from"},
		{"policy not on record", nil, vaultmek.ErrRestageNeeded, true, `{"grant":"fresh"}`, http.StatusConflict, "restage_needed"},
		{"no binding-2 rule", nil, nil, true, `{"grant":"fresh","approval_token":"` + token + `"}`, http.StatusConflict, "move_needed"},
		{"switch off", orgPlan(), nil, false, `{"grant":"fresh","approval_token":"` + token + `"}`, http.StatusConflict, "approval_not_accepted_yet"},
		{"not an approval token", orgPlan(), nil, true, `{"grant":"fresh","approval_token":"` + testJWT(`{"sub":"s"}`) + `"}`, http.StatusBadRequest, "vault-approval token"},
		{"no grant", orgPlan(), nil, true, `{}`, http.StatusBadRequest, "grant is required"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fake := newOrgMEKs(c.plan, c.prepErr)
			url, _ := orgEscrowedServer(t, fake, c.accept)
			resp, body := doJSON(t, "POST", url+orgApproveURL, devAuth, c.req)
			if resp.StatusCode != c.code || !strings.Contains(string(body), c.want) || strings.Contains(string(body), `"approval":`) {
				t.Fatalf("%d %s", resp.StatusCode, body)
			}
			if len(fake.v2sent) != 0 {
				t.Fatal("an update was sent")
			}
		})
	}
}

// A sovereign instance has no org key to approve.
func TestOrgApprovalNeedsEscrowed(t *testing.T) {
	fake := newOrgMEKs(orgPlan(), nil)
	ts := newFullServer(t, func(s *Server) { s.MEKs = fake })
	resp, body := doJSON(t, "POST", ts.URL+orgApproveURL, devAuth, `{"grant":"fresh"}`)
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(body), "not an escrowed instance") {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
}

// When the new policy cannot be read back, the approval still stands and
// says the record was not updated; org_mek_ref is left as it was.
func TestOrgApprovalRecordFailureLeavesRef(t *testing.T) {
	fake := newOrgMEKs(orgPlan(), nil)
	fake.readErr = fmt.Errorf("vault error: unavailable")
	url, srv := orgEscrowedServer(t, fake, true)
	resp, body := doJSON(t, "POST", url+orgApproveURL, devAuth, `{"grant":"fresh","approval_token":"`+testJWT(`{"vault_op":"op"}`)+`"}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"policy_recorded":false`) {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	if srv.CurrentConfig().OrgMEKRef != orgRef() {
		t.Fatal("org_mek_ref changed without a policy read back")
	}
}
