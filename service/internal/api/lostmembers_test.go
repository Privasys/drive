package api

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/Privasys/drive/service/internal/vaultmek"
)

// v2Server4 is v2Server with a key on four members at threshold 2.
func v2Server4(t *testing.T, f *v2MEKs) string {
	t.Helper()
	ts := newFullServer(t, func(s *Server) { s.MEKs = f; acceptApprovals(s) })
	_, _ = doJSON(t, "POST", ts.URL+"/v1/me/tenant", devAuth, "")
	resp, body := doJSON(t, "POST", ts.URL+"/v1/me/tenant/key", devAuth,
		`{"grant":"g","handle":"`+user1Handle+`","constellation":{"endpoints":["v1:1","v2:2","v3:3","v4:4"],"mrenclave":"00","attestation_server":"as","threshold":2}}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("adopt: %d %s", resp.StatusCode, body)
	}
	f.loadErr = errors.New("vaultmek: only 0/2 shares recovered: vault error: caller is not in policy.principals")
	return ts.URL
}

func newV2Fake() *v2MEKs {
	mek := sha256.Sum256([]byte("vault-held-tenant-mek"))
	return &v2MEKs{fakeMEKs: &fakeMEKs{mek: mek[:], clearOnRefresh: true}, plan: &vaultmek.TeesApprovalV2{
		NewPolicyJSON: json.RawMessage(`{"v":2}`), Target: "cd", PolicyVersion: 3,
		Members: []string{"m1"}, CurrentPolicyJSON: json.RawMessage(`{"v":1}`),
	}}
}

// A member the platform marks as lost is left out of both steps of the
// approval, and the caller is told which members it covers.
func TestApprovalLeavesOutALostMember(t *testing.T) {
	fake := newV2Fake()
	url := v2Server4(t, fake)

	resp, body := doJSON(t, "POST", url+"/v1/me/tenant/key", devAuth, `{"grant":"fresh","lost_endpoints":["v2:2"]}`)
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(body), `"lost_members":["v2:2"]`) ||
		!strings.Contains(string(body), `"covered_members":["v1:1","v3:3","v4:4"]`) {
		t.Fatalf("step 1: %d %s", resp.StatusCode, body)
	}
	approval := testJWT(`{"vault_op":"op-2"}`)
	resp, body = doJSON(t, "POST", url+"/v1/me/tenant/key", devAuth, `{"grant":"fresh","lost_endpoints":["v2:2"],"approval_token":"`+approval+`"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("step 2: %d %s", resp.StatusCode, body)
	}
	for _, eps := range append(fake.prepEPs, fake.sentEPs...) {
		if strings.Join(eps, ",") != "v1:1,v3:3,v4:4" {
			t.Fatalf("members given %v, want v1:1,v3:3,v4:4", eps)
		}
	}
	if len(fake.sentEPs) != 1 {
		t.Fatalf("sent %d updates, want 1", len(fake.sentEPs))
	}
}

// Without a lost list every member is still asked: nothing is left out
// because a member does not answer.
func TestApprovalWithoutLostAsksEveryMember(t *testing.T) {
	fake := newV2Fake()
	url := v2Server4(t, fake)
	resp, body := doJSON(t, "POST", url+"/v1/me/tenant/key", devAuth, `{"grant":"fresh"}`)
	if resp.StatusCode != http.StatusConflict || len(fake.prepEPs) != 1 || len(fake.prepEPs[0]) != 4 {
		t.Fatalf("%d %s, members %v", resp.StatusCode, body, fake.prepEPs)
	}
}

// A lost list that is not the key's, or leaves too few, is refused before
// anything is asked of the vaults.
func TestApprovalRefusesABadLostList(t *testing.T) {
	for _, lost := range []string{
		`["v9:9"]`,               // not a member
		`["v1:1","v2:2"]`,        // 2 of 4 left: not more than half
		`["v1:1","v2:2","v3:3"]`, // 1 left
	} {
		fake := newV2Fake()
		url := v2Server4(t, fake)
		resp, body := doJSON(t, "POST", url+"/v1/me/tenant/key", devAuth, `{"grant":"fresh","lost_endpoints":`+lost+`}`)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: %d %s, want 400", lost, resp.StatusCode, body)
		}
		if len(fake.prepEPs) != 0 || len(fake.v2sent) != 0 {
			t.Fatalf("%s: the vaults were asked", lost)
		}
	}
}
