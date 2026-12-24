package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Privasys/drive/service/internal/attrbilling"
	"github.com/Privasys/drive/service/internal/config"
	"github.com/Privasys/drive/service/internal/disclosure"
)

// browserMint stands in for the sharer's browser authorising the payment at
// the platform for one link: a standing grant bound to client and to linkID.
func (m *fakeMarket) browserMint(linkID, client string, attrs []string, maxUses int, limit int64) string {
	id := uuid.NewString()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.grants[id] = &fakeGrant{ID: id, mintCall: mintCall{ClientID: client, Attributes: attrs, Standing: true,
		MaxUses: maxUses, SpendLimitCredits: limit, LinkRef: attrbilling.LinkRef(linkID)}}
	return id
}

func (m *fakeMarket) revokedByApp() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.appRevoked...)
}

// sealedLink creates a link on a sealed session (no token), unfunded.
func sealedLink(t *testing.T, url, tenantID, nodeID, owner, body string) map[string]any {
	t.Helper()
	code, b := doReq(t, sealedReq(t, "POST", fmt.Sprintf("%s/v1/tenants/%s/nodes/%s/links", url, tenantID, nodeID), owner, "", body))
	if code != 201 {
		t.Fatalf("create link: %d %s", code, b)
	}
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

// fundLink sends a link the payment made out to it.
func fundLink(t *testing.T, url, tenantID, linkID, owner, grantID string) (int, string) {
	t.Helper()
	code, b := doReq(t, sealedReq(t, "POST", fmt.Sprintf("%s/v1/tenants/%s/links/%s/billing-grant", url, tenantID, linkID),
		owner, "", fmt.Sprintf(`{"grant_id":%q}`, grantID)))
	return code, string(b)
}

// fundedSealedLink is a link a sealed sharer created and then funded.
func fundedSealedLink(t *testing.T, url string, market *fakeMarket, tenantID, nodeID, owner, body string, paid ...string) map[string]any {
	t.Helper()
	link := sealedLink(t, url, tenantID, nodeID, owner, body)
	grant := market.browserMint(link["id"].(string), "drive-web", paid, 0, 0)
	if code, b := fundLink(t, url, tenantID, link["id"].(string), owner, grant); code != 200 {
		t.Fatalf("fund: %d %s", code, b)
	}
	link["billing_grant"] = grant
	return link
}

// A sealed sharer's link is created unfunded and refuses visitors; their
// browser pays for it at the platform, made out to the link, and Drive takes
// the payment only after reading it there as itself.
func TestSealedSharerFundsTheLinkAfterCreatingIt(t *testing.T) {
	ts, srv, market := billedServer(t)
	const owner = "user-1"
	tenantID, nodeID, _ := ownerTenantWithFile(t, ts.URL, owner)

	code, b := doReq(t, sealedReq(t, "GET", ts.URL+"/v1/attributes/offer", owner, "", ""))
	if code != 200 || !strings.Contains(string(b), `"paid":true`) || !strings.Contains(string(b), `"client_id":"drive-web"`) {
		t.Fatalf("offer: %d %s", code, b)
	}
	// Funding sent at creation is refused: the payment must name the link.
	if code, b := doReq(t, sealedReq(t, "POST", fmt.Sprintf("%s/v1/tenants/%s/nodes/%s/links", ts.URL, tenantID, nodeID), owner, "",
		`{"mode":"restricted","required_attributes":["document_valid"],"billing":{"grant_id":"`+uuid.NewString()+`"}}`)); code != http.StatusBadRequest {
		t.Fatalf("funding at creation: %d %s", code, b)
	}

	link := sealedLink(t, ts.URL, tenantID, nodeID, owner,
		`{"mode":"restricted","uses":"once","required_attributes":["name","given_name","given_name_id","document_valid"]}`)
	linkID := link["id"].(string)
	if got := fmt.Sprint(link["paid_attributes"]); got != "[privasys:given_name privasys:document_valid]" {
		t.Fatalf("paid_attributes = %s", got)
	}
	if link["billing_state"] != billingAwaiting {
		t.Fatalf("billing_state = %v, want awaiting_funding", link["billing_state"])
	}
	paid := []string{"privasys:given_name", "privasys:document_valid"}
	other := sealedLink(t, ts.URL, tenantID, nodeID, owner, `{"mode":"restricted","uses":"once","required_attributes":["document_valid"]}`)

	unfunded := func(name string) {
		t.Helper()
		_, preview := previewLink(t, ts.URL, linkID, link["secret"].(string))
		if preview["billing_grant"] != nil || preview["billing_state"] != billingAwaiting {
			t.Fatalf("%s: the refused payment was recorded: %v", name, preview)
		}
	}
	revoked := market.browserMint(linkID, "drive-web", paid, 1, 0)
	market.grants[revoked].Revoked = true
	for name, c := range map[string]struct {
		grant string
		want  int
	}{
		"not a grant id":       {"%", http.StatusBadRequest},
		"unknown to the app":   {uuid.NewString(), http.StatusBadRequest},
		"another client":       {market.browserMint(linkID, "elsewhere", paid, 1, 0), http.StatusBadRequest},
		"made out to another":  {market.browserMint(other["id"].(string), "drive-web", paid, 1, 0), http.StatusBadRequest},
		"covers less":          {market.browserMint(linkID, "drive-web", paid[:1], 1, 0), http.StatusBadRequest},
		"covers more":          {market.browserMint(linkID, "drive-web", append(paid, "privasys:birthdate"), 1, 0), http.StatusBadRequest},
		"reusable for one-off": {market.browserMint(linkID, "drive-web", paid, 0, 0), http.StatusBadRequest},
		"withdrawn":            {revoked, http.StatusBadRequest},
		"no link_ref": {func() string {
			g := market.browserMint(linkID, "drive-web", paid, 1, 0)
			market.grants[g].LinkRef = ""
			return g
		}(), http.StatusBadRequest},
	} {
		if code, b := fundLink(t, ts.URL, tenantID, linkID, owner, c.grant); code != c.want {
			t.Errorf("%s: %d %s, want %d", name, code, b, c.want)
		}
		unfunded(name)
	}

	grant := market.browserMint(linkID, "drive-web", paid, 1, 0)
	code, raw := fundLink(t, ts.URL, tenantID, linkID, owner, grant)
	if code != 200 || !strings.Contains(raw, `"billing_state":"funded"`) || !strings.Contains(raw, `"billing_credits":10030`) {
		t.Fatalf("fund: %d %s", code, raw)
	}
	_, preview := previewLink(t, ts.URL, linkID, link["secret"].(string))
	if preview["billing_grant"] != grant {
		t.Fatalf("preview: %v", preview)
	}
	market.mu.Lock()
	bearers := len(market.bearers)
	market.mu.Unlock()
	if bearers != 0 {
		t.Fatalf("Drive sent %d calls with a token", bearers)
	}
	// The same payment never funds a second link.
	if code, b := fundLink(t, ts.URL, tenantID, other["id"].(string), owner, grant); code/100 == 2 {
		t.Fatalf("a payment on a second link: %d %s", code, b)
	}

	srv.InstallConfig(&config.Config{Mode: config.ModeSovereign})
	if code, b := doReq(t, sealedReq(t, "GET", ts.URL+"/v1/attributes/offer", owner, "", "")); code != 200 || !strings.Contains(string(b), "no_marketplace") {
		t.Fatalf("offer without a marketplace: %d %s", code, b)
	}
}

// A reusable link's payment carries the link's spending limit; a renewal must
// cover what the link requires, and the payment it replaces is withdrawn.
func TestRenewingALinksPayment(t *testing.T) {
	ts, srv, market := billedServer(t)
	const owner = "user-1"
	tenantID, nodeID, _ := ownerTenantWithFile(t, ts.URL, owner)
	link := sealedLink(t, ts.URL, tenantID, nodeID, owner,
		`{"mode":"restricted","uses":"many","spend_limit_credits":500,"required_attributes":["document_valid"]}`)
	linkID := link["id"].(string)
	paid := []string{"privasys:document_valid"}
	if code, b := fundLink(t, ts.URL, tenantID, linkID, owner, market.browserMint(linkID, "drive-web", paid, 0, 400)); code != http.StatusBadRequest {
		t.Fatalf("another spending limit: %d %s", code, b)
	}
	first := market.browserMint(linkID, "drive-web", paid, 0, 500)
	if code, b := fundLink(t, ts.URL, tenantID, linkID, owner, first); code != 200 {
		t.Fatalf("fund: %d %s", code, b)
	}
	if code, b := fundLink(t, ts.URL, tenantID, linkID, owner, market.browserMint(linkID, "drive-web", []string{"privasys:given_name"}, 0, 500)); code != http.StatusBadRequest {
		t.Fatalf("a payment for something else: %d %s", code, b)
	}
	second := market.browserMint(linkID, "drive-web", paid, 0, 500)
	if code, b := fundLink(t, ts.URL, tenantID, linkID, owner, second); code != 200 {
		t.Fatalf("renew: %d %s", code, b)
	}
	_, preview := previewLink(t, ts.URL, linkID, link["secret"].(string))
	if preview["billing_grant"] != second {
		t.Fatalf("preview: %v", preview)
	}
	srv.sweepLinkBilling(context.Background(), time.Now().UTC())
	if got := market.revokedByApp(); len(got) != 1 || got[0] != first {
		t.Fatalf("withdrawn after the renewal: %v, want only the replaced payment", got)
	}
}

// However a funded link ends, Drive withdraws its payment as itself, and keeps
// trying until the platform confirms.
func TestAnEndedLinkStopsBeingPaidFor(t *testing.T) {
	ts, srv, market := billedServer(t)
	ctx := context.Background()
	const owner = "user-1"
	tenantID, nodeID, _ := ownerTenantWithFile(t, ts.URL, owner)
	body := `{"mode":"restricted","required_attributes":["document_valid"]}`
	paid := "privasys:document_valid"

	// Deleted by its sharer: withdrawn at once.
	deleted := fundedSealedLink(t, ts.URL, market, tenantID, nodeID, owner, body, paid)
	if code, b := doReq(t, sealedReq(t, "DELETE", fmt.Sprintf("%s/v1/tenants/%s/grants/%s", ts.URL, tenantID, deleted["id"]), owner, "", "")); code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", code, b)
	}
	if got := market.revokedByApp(); len(got) != 1 || got[0] != deleted["billing_grant"] {
		t.Fatalf("after delete: %v", got)
	}

	// Gone with its node or tenant (the row cascades): withdrawn by the sweep.
	cascaded := fundedSealedLink(t, ts.URL, market, tenantID, nodeID, owner, body, paid)
	if _, err := srv.Store.DB.ExecContext(ctx, `DELETE FROM grants WHERE id = ?`, cascaded["id"]); err != nil {
		t.Fatal(err)
	}
	srv.sweepLinkBilling(ctx, time.Now().UTC())
	if got := market.revokedByApp(); len(got) != 1 {
		t.Fatalf("a link just gone is left alone during the grace: %v", got)
	}
	srv.sweepLinkBilling(ctx, time.Now().UTC().Add(heldGrantGrace+time.Minute))
	if got := market.revokedByApp(); len(got) != 2 || got[1] != cascaded["billing_grant"] {
		t.Fatalf("after the cascade: %v", got)
	}

	// Expired: withdrawn by the sweep.
	exp := time.Now().Add(time.Hour).Unix()
	expiring := fundedSealedLink(t, ts.URL, market, tenantID, nodeID, owner,
		fmt.Sprintf(`{"mode":"restricted","required_attributes":["document_valid"],"expires_unix":%d}`, exp), paid)
	srv.sweepLinkBilling(ctx, time.Now().UTC().Add(2*time.Hour))
	if got := market.revokedByApp(); len(got) != 3 || got[2] != expiring["billing_grant"] {
		t.Fatalf("after expiry: %v", got)
	}

	// A withdrawal that fails is held and retried until it succeeds.
	failing := fundedSealedLink(t, ts.URL, market, tenantID, nodeID, owner, body, paid)
	market.mu.Lock()
	market.failRevokes = 2
	market.mu.Unlock()
	if code, _ := doReq(t, sealedReq(t, "DELETE", fmt.Sprintf("%s/v1/tenants/%s/grants/%s", ts.URL, tenantID, failing["id"]), owner, "", "")); code != http.StatusNoContent {
		t.Fatalf("delete: %d", code)
	}
	srv.sweepLinkBilling(ctx, time.Now().UTC())
	if got := market.revokedByApp(); len(got) != 3 {
		t.Fatalf("withdrawn despite the outage: %v", got)
	}
	held, _ := srv.Store.ListHeldBillingGrants(ctx)
	if len(held) != 1 || held[0].GrantID != failing["billing_grant"] || held[0].Attempts != 2 {
		t.Fatalf("held after two failures: %+v", held)
	}
	srv.sweepLinkBilling(ctx, time.Now().UTC())
	if got := market.revokedByApp(); len(got) != 4 || got[3] != failing["billing_grant"] {
		t.Fatalf("after the retry: %v", got)
	}
	if held, _ := srv.Store.ListHeldBillingGrants(ctx); len(held) != 0 {
		t.Fatalf("still held: %+v", held)
	}
}

// A link that asks for paid attributes and is never funded is removed.
func TestAnUnfundedLinkIsRemoved(t *testing.T) {
	ts, srv, _ := billedServer(t)
	const owner = "user-1"
	tenantID, nodeID, _ := ownerTenantWithFile(t, ts.URL, owner)
	link := sealedLink(t, ts.URL, tenantID, nodeID, owner, `{"mode":"restricted","required_attributes":["document_valid"]}`)
	free := sealedLink(t, ts.URL, tenantID, nodeID, owner, `{"mode":"restricted","required_attributes":["name"]}`)
	srv.sweepLinkBilling(context.Background(), time.Now().UTC().Add(time.Hour))
	if code, _ := previewLink(t, ts.URL, link["id"].(string), link["secret"].(string)); code != 200 {
		t.Fatalf("removed within its day: %d", code)
	}
	srv.sweepLinkBilling(context.Background(), time.Now().UTC().Add(unfundedLinkLifetime+time.Hour))
	if code, _ := previewLink(t, ts.URL, link["id"].(string), link["secret"].(string)); code == 200 {
		t.Fatal("an unfunded link outlived its day")
	}
	if code, _ := previewLink(t, ts.URL, free["id"].(string), free["secret"].(string)); code != 200 {
		t.Fatalf("a free link was removed: %d", code)
	}
}

// The payment behind a link is told to its creator alone: anyone else who may
// share the item sees the link, and could otherwise charge them with it.
func TestOnlyTheCreatorIsToldThePayment(t *testing.T) {
	ts, _, market := billedServer(t)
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
	nodeID := mkFolder(t, ts.URL, tenant.ID, owner, "shared", "")
	link := fundedSealedLink(t, ts.URL, market, tenant.ID, nodeID, owner,
		`{"mode":"restricted","required_attributes":["document_valid"]}`, "privasys:document_valid")
	path := fmt.Sprintf("%s/v1/tenants/%s/nodes/%s/links", ts.URL, tenant.ID, nodeID)
	for sub, want := range map[string]string{owner: link["billing_grant"].(string), member: ""} {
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
	ts, _, market := billedServer(t)
	const owner, visitor = "user-1", "user-2"
	tenantID, nodeID, _ := ownerTenantWithFile(t, ts.URL, owner)
	link := fundedSealedLink(t, ts.URL, market, tenantID, nodeID, owner,
		`{"mode":"restricted","required_attributes":["document_valid","given_name"]}`, "privasys:document_valid")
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
	ts, srv, market := billedServer(t)
	const owner, visitor = "user-1", "user-2"
	issuer, mint := proofIssuer(t)
	srv.Proofs = &disclosure.Verifier{Issuers: []string{issuer}}
	tenantID, nodeID, _ := ownerTenantWithFile(t, ts.URL, owner)
	link := fundedSealedLink(t, ts.URL, market, tenantID, nodeID, owner,
		`{"mode":"restricted","required_attributes":["document_valid"]}`, "privasys:document_valid")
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

// The bearer mint (SDK callers before 0.3.0) still works, says it is
// deprecated, and names its link, so Drive can withdraw it as itself.
func TestTheBearerMintIsDeprecatedAndNamesItsLink(t *testing.T) {
	ts, _, market := billedServer(t)
	const owner = "user-1"
	tenantID, nodeID, _ := ownerTenantWithFile(t, ts.URL, owner)
	req := bearerReq(t, "POST", fmt.Sprintf("%s/v1/tenants/%s/nodes/%s/links", ts.URL, tenantID, nodeID), owner,
		`{"mode":"restricted","required_attributes":["document_valid"]}`)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var link map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&link)
	if resp.StatusCode != 201 || resp.Header.Get("Deprecation") != "true" || link["billing_state"] != billingFunded {
		t.Fatalf("bearer create: %d deprecation=%q %v", resp.StatusCode, resp.Header.Get("Deprecation"), link)
	}
	market.mu.Lock()
	mints := append([]mintCall(nil), market.mints...)
	market.mu.Unlock()
	if len(mints) != 1 || mints[0].LinkRef != attrbilling.LinkRef(link["id"].(string)) {
		t.Fatalf("minted %+v, want one grant naming the link", mints)
	}
	if code, b := doReq(t, bearerReq(t, "DELETE", fmt.Sprintf("%s/v1/tenants/%s/grants/%s", ts.URL, tenantID, link["id"]), owner, "")); code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", code, b)
	}
	if got := market.revokedByApp(); len(got) != 1 {
		t.Fatalf("the bearer-minted grant was not withdrawn as Drive: %v", got)
	}
}

// Grants, the visitors' sign-in and the binding name one client: with
// oidc_client_id privasys-drive, a payment made out to privasys-drive is taken
// and one made out to privasys-platform (the client Drive web signs in with
// before the switch) is refused on client_id.
func TestFundingNamesTheConfiguredClient(t *testing.T) {
	ts, srv, market := billedServer(t)
	cfg := *srv.CurrentConfig()
	cfg.OIDCClientID = "privasys-drive"
	srv.InstallConfig(&cfg)
	market.mu.Lock()
	market.boundClient = "privasys-drive"
	market.mu.Unlock()
	const owner = "user-1"
	tenantID, nodeID, _ := ownerTenantWithFile(t, ts.URL, owner)
	if code, b := doReq(t, sealedReq(t, "GET", ts.URL+"/v1/attributes/offer", owner, "", "")); code != 200 || !strings.Contains(string(b), `"client_id":"privasys-drive"`) {
		t.Fatalf("offer: %d %s", code, b)
	}
	link := sealedLink(t, ts.URL, tenantID, nodeID, owner, `{"mode":"restricted","required_attributes":["document_valid"]}`)
	id := link["id"].(string)
	paid := []string{"privasys:document_valid"}
	if code, b := fundLink(t, ts.URL, tenantID, id, owner, market.browserMint(id, "privasys-platform", paid, 0, 0)); code != http.StatusBadRequest {
		t.Fatalf("a payment for privasys-platform: %d %s", code, b)
	}
	if code, b := fundLink(t, ts.URL, tenantID, id, owner, market.browserMint(id, "privasys-drive", paid, 0, 0)); code != 200 {
		t.Fatalf("a payment for privasys-drive: %d %s", code, b)
	}
}
