package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/drive/service/internal/config"
	"github.com/Privasys/drive/service/internal/disclosure"
)

const (
	testGrant  = "7d4b2f10-3c1e-4a56-9b7d-0e1f2a3b4c5d"
	testGrant2 = "8e5c3a21-4d2f-4b67-8c8e-1f2a3b4c5d6e"
)

// funding is what the web UI sends: the platform's answer to the payment
// the sharer authorised there.
func funding(grant string, lines ...string) string {
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		key, price, _ := strings.Cut(l, "=")
		out = append(out, fmt.Sprintf(`{"key":%q,"assurance":"gov_verified","price_credits":%s}`, key, price))
	}
	return fmt.Sprintf(`{"grant_id":%q,"attributes":[%s]}`, grant, strings.Join(out, ","))
}

// The web UI's sharer, on a sealed session that carries no token, pays with
// an authorisation their browser got from the platform. Drive itself never
// calls the platform for it.
func TestSealedSharerPaysWithTheirOwnAuthorisation(t *testing.T) {
	ts, srv, market := billedServer(t)
	const owner = "user-1"
	tenantID, nodeID, _ := ownerTenantWithFile(t, ts.URL, owner)
	path := fmt.Sprintf("%s/v1/tenants/%s/nodes/%s/links", ts.URL, tenantID, nodeID)
	post := func(attrs, uses, billing string) (int, map[string]any, string) {
		t.Helper()
		body := fmt.Sprintf(`{"mode":"restricted","uses":%q,"required_attributes":%s`, uses, attrs)
		if billing != "" {
			body += `,"billing":` + billing
		}
		code, b := doReq(t, sealedReq(t, "POST", path, owner, "", body+"}"))
		var out map[string]any
		_ = json.Unmarshal(b, &out)
		return code, out, string(b)
	}

	// What the dialog asks first: the client the payment is bound to.
	code, b := doReq(t, sealedReq(t, "GET", ts.URL+"/v1/attributes/offer", owner, "", ""))
	if code != 200 || !strings.Contains(string(b), `"paid":true`) || !strings.Contains(string(b), `"client_id":"drive-web"`) {
		t.Fatalf("offer: %d %s", code, b)
	}

	chosen := `["name","given_name","given_name_id","document_valid"]`
	full := funding(testGrant, "privasys:given_name=10000", "privasys:document_valid=30")
	code, link, raw := post(chosen, "once", full)
	if code != 201 {
		t.Fatalf("create link: %d %s", code, raw)
	}
	if got := fmt.Sprint(link["required_attributes"]); got != "[name given_name privasys:given_name privasys:document_valid]" {
		t.Fatalf("required_attributes = %s", got)
	}
	if got := fmt.Sprint(link["paid_attributes"]); got != "[privasys:given_name privasys:document_valid]" {
		t.Fatalf("paid_attributes = %s", got)
	}
	if link["billing_state"] != billingFunded || link["billing_credits"] != float64(10030) {
		t.Fatalf("billing: %s", raw)
	}
	_, preview := previewLink(t, ts.URL, link["id"].(string), link["secret"].(string))
	if preview["billing_grant"] != testGrant {
		t.Fatalf("preview: %v", preview)
	}
	if len(market.bearers) != 0 {
		t.Fatalf("Drive called the platform with %v", market.bearers)
	}

	// The same payment cannot fund another link, whoever creates it, nor
	// once the first link is revoked.
	if code, _, raw := post(chosen, "once", strings.Replace(full, testGrant, strings.ToUpper(testGrant), 1)); code != http.StatusConflict {
		t.Fatalf("reused grant: %d %s", code, raw)
	}
	if code, b := doReq(t, sealedReq(t, "DELETE", fmt.Sprintf("%s/v1/tenants/%s/grants/%s", ts.URL, tenantID, link["id"]), owner, "", "")); code != http.StatusNoContent {
		t.Fatalf("revoke: %d %s", code, b)
	}
	if code, _, raw := post(chosen, "once", full); code != http.StatusConflict {
		t.Fatalf("grant of a revoked link: %d %s", code, raw)
	}
	otherTenant, otherNode, _ := ownerTenantWithFile(t, ts.URL, "user-9")
	if code, b := doReq(t, sealedReq(t, "POST", fmt.Sprintf("%s/v1/tenants/%s/nodes/%s/links", ts.URL, otherTenant, otherNode), "user-9", "",
		`{"mode":"restricted","required_attributes":["given_name_id"],"billing":`+full+`}`)); code != http.StatusConflict {
		t.Fatalf("somebody else's grant: %d %s", code, b)
	}

	// What the payment does not cover, or covers for nothing, is refused.
	for name, c := range map[string][2]string{
		"no payment":       {`["given_name_id"]`, ""},
		"not covered":      {`["given_name_id","document_valid"]`, funding(testGrant2, "privasys:document_valid=30")},
		"priced at zero":   {`["given_name_id"]`, funding(testGrant2, "privasys:given_name=0")},
		"covers nothing":   {`["given_name_id"]`, funding(testGrant2)},
		"not a grant":      {`["given_name_id"]`, funding("%", "privasys:given_name=10000")},
		"only free chosen": {`["name"]`, funding(testGrant2, "privasys:given_name=10000")},
		"a bare key":       {`["given_name_id"]`, funding(testGrant2, "given_name=10000")},
	} {
		if code, _, raw := post(c[0], "many", c[1]); code != http.StatusBadRequest {
			t.Errorf("%s: want 400, got %d %s", name, code, raw)
		}
	}
	// Free attributes need no payment.
	if code, _, raw := post(`["name","given_name"]`, "many", ""); code != 201 {
		t.Fatalf("free attributes: %d %s", code, raw)
	}

	srv.InstallConfig(&config.Config{Mode: config.ModeSovereign})
	if code, b := doReq(t, sealedReq(t, "GET", ts.URL+"/v1/attributes/offer", owner, "", "")); code != 200 || !strings.Contains(string(b), "no_marketplace") {
		t.Fatalf("offer without a marketplace: %d %s", code, b)
	}
}

// Renewing a link's payment must cover what it requires, and leaves the old
// authorisation unusable for any other link.
func TestRenewingALinksPayment(t *testing.T) {
	ts, _, _ := billedServer(t)
	const owner = "user-1"
	tenantID, nodeID, _ := ownerTenantWithFile(t, ts.URL, owner)
	path := fmt.Sprintf("%s/v1/tenants/%s/nodes/%s/links", ts.URL, tenantID, nodeID)
	create := func(billing string) (int, []byte) {
		return doReq(t, sealedReq(t, "POST", path, owner, "",
			`{"mode":"restricted","required_attributes":["document_valid"],"billing":`+billing+`}`))
	}
	code, b := create(funding(testGrant, "privasys:document_valid=30"))
	if code != 201 {
		t.Fatalf("create: %d %s", code, b)
	}
	var link map[string]any
	_ = json.Unmarshal(b, &link)
	renew := func(billing string) int {
		code, _ := doReq(t, sealedReq(t, "POST", fmt.Sprintf("%s/v1/tenants/%s/links/%s/billing-grant", ts.URL, tenantID, link["id"]),
			owner, "", `{"billing":`+billing+`}`))
		return code
	}
	if code := renew(funding(testGrant2, "privasys:given_name=10000")); code != http.StatusBadRequest {
		t.Fatalf("a payment for something else: %d", code)
	}
	if code := renew(funding(testGrant2, "privasys:document_valid=30")); code != 200 {
		t.Fatalf("renew: %d", code)
	}
	_, preview := previewLink(t, ts.URL, link["id"].(string), link["secret"].(string))
	if preview["billing_grant"] != testGrant2 {
		t.Fatalf("preview: %v", preview)
	}
	if code, b := create(funding(testGrant, "privasys:document_valid=30")); code != http.StatusConflict {
		t.Fatalf("the replaced payment on another link: %d %s", code, b)
	}
}

// The payment behind a link is told to its creator alone: anyone else who may
// share the item sees the link, and could otherwise charge them with it.
func TestOnlyTheCreatorIsToldThePayment(t *testing.T) {
	ts, _, _ := billedServer(t)
	const owner, member = "user-1", "user-2"
	code, b := doReq(t, bearerReq(t, "POST", ts.URL+"/v1/tenants", owner, `{"kind":"enterprise","name":"Team"}`))
	if code != 201 {
		t.Fatalf("workspace: %d %s", code, b)
	}
	var tenant struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(b, &tenant)
	if code, b := doReq(t, bearerReq(t, "POST", ts.URL+"/v1/tenants/"+tenant.ID+"/members", owner,
		`{"user_sub":"`+member+`","role":"contributor"}`)); code/100 != 2 {
		t.Fatalf("member: %d %s", code, b)
	}
	path := fmt.Sprintf("%s/v1/tenants/%s/nodes/%s/links", ts.URL, tenant.ID, mkFolder(t, ts.URL, tenant.ID, owner, "shared", ""))
	if code, b := doReq(t, sealedReq(t, "POST", path, owner, "",
		`{"mode":"restricted","required_attributes":["document_valid"],"billing":`+funding(testGrant, "privasys:document_valid=30")+`}`)); code != 201 {
		t.Fatalf("create: %d %s", code, b)
	}
	for sub, want := range map[string]string{owner: testGrant, member: ""} {
		code, b := doReq(t, sealedReq(t, "GET", path, sub, "", ""))
		var out struct {
			Links []linkView `json:"links"`
		}
		_ = json.Unmarshal(b, &out)
		if code != 200 || len(out.Links) != 1 || out.Links[0].BillingGrant != want {
			t.Fatalf("%s: %d %s", sub, code, b)
		}
	}
}

// A visitor on a sealed session hands over the proof itself: the token
// privasys.id mints for an app carries nothing a sign-in disclosed.
// Anything that is not a proof buys nothing.
func TestSealedVisitorPresentsTheProof(t *testing.T) {
	ts, _, _ := billedServer(t)
	const owner, visitor = "user-1", "user-2"
	tenantID, nodeID, _ := ownerTenantWithFile(t, ts.URL, owner)
	code, b := doReq(t, sealedReq(t, "POST", fmt.Sprintf("%s/v1/tenants/%s/nodes/%s/links", ts.URL, tenantID, nodeID), owner, "",
		`{"mode":"restricted","required_attributes":["document_valid","given_name"],"billing":`+
			funding(testGrant, "privasys:document_valid=30")+`}`))
	if code != 201 {
		t.Fatalf("create: %d %s", code, b)
	}
	var link map[string]any
	_ = json.Unmarshal(b, &link)
	call := func(verb, proof string) (int, string) {
		code, b := doReq(t, sealedReq(t, "POST", fmt.Sprintf("%s/v1/links/%s/%s", ts.URL, link["id"], verb), visitor, "",
			fmt.Sprintf(`{"secret":%q,"attributes":{"privasys:document_valid":%q,"given_name":"Ada"}}`, link["secret"], proof)))
		return code, string(b)
	}
	for _, typed := range []string{"", "true", "a.b.c", "x~"} {
		if code, b := call("redeem", typed); code != http.StatusForbidden || !strings.Contains(b, "privasys:document_valid") {
			t.Fatalf("%q: %d %s", typed, code, b)
		}
	}
	if _, b := call("resolve", ""); !strings.Contains(b, `"unproven_attributes":["privasys:document_valid"]`) {
		t.Fatalf("resolve without the proof: %s", b)
	}
	if _, b := call("resolve", "a.b.c~"); !strings.Contains(b, `"unproven_attributes":[]`) {
		t.Fatalf("resolve with the proof: %s", b)
	}
	if code, b := call("redeem", "a.b.c~"); code != 200 || !strings.Contains(b, `"pending"`) {
		t.Fatalf("redeem with the proof: %d %s", code, b)
	}
}

// A proof in the request goes through the same check as one in a token: the
// real verifier refuses a "no", another person's and another app's.
func TestAPresentedProofIsVerified(t *testing.T) {
	ts, srv, _ := billedServer(t)
	const owner, visitor = "user-1", "user-2"
	issuer, mint := proofIssuer(t)
	srv.Proofs = &disclosure.Verifier{Issuers: []string{issuer}}
	tenantID, nodeID, _ := ownerTenantWithFile(t, ts.URL, owner)
	_, b := doReq(t, sealedReq(t, "POST", fmt.Sprintf("%s/v1/tenants/%s/nodes/%s/links", ts.URL, tenantID, nodeID), owner, "",
		`{"mode":"restricted","required_attributes":["document_valid"],"billing":`+funding(testGrant, "privasys:document_valid=30")+`}`))
	var link map[string]any
	_ = json.Unmarshal(b, &link)
	redeem := func(over map[string]any) (int, string) {
		p := map[string]any{"iss": issuer, "sub": visitor, "aud": "drive-web", "claim": "document_valid",
			"value": true, "exp": time.Now().Add(5 * time.Minute).Unix()}
		for k, v := range over {
			p[k] = v
		}
		code, b := doReq(t, sealedReq(t, "POST", fmt.Sprintf("%s/v1/links/%s/redeem", ts.URL, link["id"]), visitor, "",
			fmt.Sprintf(`{"secret":%q,"attributes":{"privasys:document_valid":%q}}`, link["secret"], mint(p))))
		return code, string(b)
	}
	for name, over := range map[string]map[string]any{
		"a no":                 {"value": false},
		"someone else's proof": {"sub": "user-9"},
		"another app's proof":  {"aud": "elsewhere"},
		"another claim":        {"claim": "age_over_18"},
		"an old proof":         {"exp": time.Now().Add(-time.Hour).Unix()},
	} {
		if code, b := redeem(over); code != http.StatusForbidden {
			t.Fatalf("%s: %d %s", name, code, b)
		}
	}
	if code, b := redeem(nil); code != 200 || !strings.Contains(b, `"pending"`) {
		t.Fatalf("a valid proof: %d %s", code, b)
	}
}
