// Package attrbilling reaches the platform's attribute marketplace on
// behalf of the user doing the asking: the catalogue of disclosable
// attributes, what a chosen set costs, and the billing grant that funds
// one recipient's disclosure.
//
// Every call carries that user's own bearer token, and that is the
// security model rather than a convenience. The control plane resolves
// the payer from the bearer and ignores any payer named in a body, so
// Drive cannot charge an account that did not authorise the charge. It
// can only spend a grant the payer minted themselves.
package attrbilling

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Attribute is one catalogue entry. Key is the namespaced form
// ("privasys:document_valid"): the reservation resolves attributes by
// namespace, so a bare name is refused there and must never be sent.
type Attribute struct {
	Key       string `json:"key"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	// Assurance is the provider's own declaration, passed through from the
	// registry verbatim: "gov_verified" for a disclosure the identity-verifier
	// certifies against a government document, "self_asserted" by default. It
	// is not the none/provider/gov ladder the IdP uses on a token, and nothing
	// here branches on it — Paid is what decides whether funding is needed.
	Assurance    string `json:"assurance"`
	PriceCredits int64  `json:"price_credits"`
	Description  string `json:"description,omitempty"`
}

// Paid reports whether disclosing a carries a marketplace charge. Only
// paid attributes need funding; a self-asserted one discloses free.
func (a Attribute) Paid() bool { return a.PriceCredits > 0 }

// Line is one chosen attribute priced for display, as returned by both
// the quote and the mint.
type Line struct {
	Key          string `json:"key"`
	Namespace    string `json:"namespace"`
	Assurance    string `json:"assurance"`
	PriceCredits int64  `json:"price_credits"`
}

// Quote is the priced breakdown of a chosen set, shown to the payer
// before they commit to it.
type Quote struct {
	Attributes   []Line `json:"attributes"`
	TotalCredits int64  `json:"total_credits"`
}

// Grant is a minted funding promise. It is single-use and bound to one
// OAuth client, so it funds exactly one sign-in: the id travels to the
// recipient and is spent when their authorization request reserves the
// disclosure.
type Grant struct {
	ID            string    `json:"id"`
	ExpiresAt     time.Time `json:"expires_at"`
	QuotedCredits int64     `json:"quoted_credits"`
	MaxCredits    int64     `json:"max_credits"`
	Attributes    []Line    `json:"attributes"`
}

// Client calls the control plane's marketplace endpoints.
type Client struct {
	BaseURL string
	HC      *http.Client
	// Identity authenticates the calls Drive makes as itself (the App*
	// methods): its attested app identity, never a person's token.
	Identity IdentityHeaders
}

// IdentityHeaders returns the app-identity header triple for one call.
type IdentityHeaders func(ctx context.Context) (identityB64, challengeB64, evidenceB64 string, err error)

// New returns a client, or nil when no control-plane base URL is
// configured (off-platform: there is no marketplace to ask, and
// required attributes stay self-asserted).
func New(baseURL string) *Client {
	if baseURL == "" {
		return nil
	}
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		HC:      &http.Client{Timeout: 20 * time.Second},
	}
}

// StatusError is a non-2xx answer, kept whole. The control plane's
// refusals are actionable to the person choosing the attributes ("unknown
// attribute", "max_credits is below the current price"), so they are
// carried back rather than flattened into "billing failed".
type StatusError struct {
	Status int
	Body   string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("attribute marketplace: %d: %s", e.Status, e.Body)
}

// Catalogue lists the attributes a sharer may require, with their prices
// and assurance. Read straight from the platform so a newly published
// attribute appears without a Drive release.
func (c *Client) Catalogue(ctx context.Context, bearer string) ([]Attribute, error) {
	var out struct {
		Attributes []Attribute `json:"attributes"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/attributes", bearer, nil, &out); err != nil {
		return nil, err
	}
	return out.Attributes, nil
}

// Quote prices a chosen set without committing to it.
func (c *Client) Quote(ctx context.Context, bearer string, keys []string) (*Quote, error) {
	var out Quote
	body := map[string]any{"attributes": keys}
	if err := c.do(ctx, http.MethodPost, "/api/v1/attribute-billing-grants/quote", bearer, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Mint issues a billing grant against the bearer's own account for one
// recipient's disclosure at clientID.
//
// max_credits is deliberately omitted: it means "whatever this costs
// when it is spent", which is what a sharer intends. Naming today's
// figure would turn a price change between minting and the recipient
// arriving into a failed sign-in.
func (c *Client) Mint(ctx context.Context, bearer, clientID string, keys []string, ttl time.Duration) (*Grant, error) {
	var out Grant
	body := map[string]any{
		"client_id":   clientID,
		"attributes":  keys,
		"ttl_seconds": int64(ttl / time.Second),
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/attribute-billing-grants", bearer, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// StandingTerms are the limits a sharer sets on a share that may be opened
// more than once. MaxUses 1 is a one-off share; zero values mean no limit.
type StandingTerms struct {
	MaxUses           int
	SpendLimitCredits int64
	// LinkRef binds the grant to one share link (LinkRef below), so the
	// app it is bound to can tell which link it pays for.
	LinkRef string
}

// MintStanding issues a standing grant against the bearer's own account: one
// payment authorisation for every visitor of a share, counted by the platform
// only when a disclosure actually happens (a reload or an abandoned sign-in
// costs nothing), until its limits are reached or it is revoked. It does not
// expire.
func (c *Client) MintStanding(ctx context.Context, bearer, clientID string, keys []string, terms StandingTerms) (*Grant, error) {
	var out Grant
	body := map[string]any{
		"client_id":  clientID,
		"attributes": keys,
		"standing":   true,
	}
	if terms.MaxUses > 0 {
		body["max_uses"] = terms.MaxUses
	}
	if terms.SpendLimitCredits > 0 {
		body["spend_limit_credits"] = terms.SpendLimitCredits
	}
	if terms.LinkRef != "" {
		body["link_ref"] = terms.LinkRef
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/attribute-billing-grants", bearer, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Revoke withdraws a grant the bearer's account issued.
func (c *Client) Revoke(ctx context.Context, bearer, grantID string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/attribute-billing-grants/"+url.PathEscape(grantID), bearer, nil, nil)
}

func (c *Client) do(ctx context.Context, method, path, bearer string, body, out any) error {
	return c.send(ctx, method, path, func(req *http.Request) error {
		req.Header.Set("Authorization", "Bearer "+bearer)
		return nil
	}, body, out)
}

// doApp is do, authenticated as Drive's attested app identity.
func (c *Client) doApp(ctx context.Context, method, path string, body, out any) error {
	if c.Identity == nil {
		return ErrNoAppIdentity
	}
	return c.send(ctx, method, path, func(req *http.Request) error {
		id, ch, ev, err := c.Identity(ctx)
		if err != nil {
			return err
		}
		req.Header.Set("X-Privasys-App-Identity", id)
		req.Header.Set("X-Privasys-App-Challenge", ch)
		req.Header.Set("X-Privasys-App-Evidence", ev)
		return nil
	}, body, out)
}

func (c *Client) send(ctx context.Context, method, path string, auth func(*http.Request) error, body, out any) error {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rdr)
	if err != nil {
		return err
	}
	if err := auth(req); err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HC.Do(req)
	if err != nil {
		return fmt.Errorf("attribute marketplace: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return &StatusError{Status: resp.StatusCode, Body: strings.TrimSpace(string(raw))}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// ErrNoAppIdentity: the calls Drive makes as itself need its attested app
// identity, which exists only on the platform.
var ErrNoAppIdentity = errors.New("attribute marketplace: no app identity to call as")

// LinkRef is the reference a billing grant carries for the share link it
// pays for: a digest of the link id, so the platform never holds a working
// link id.
func LinkRef(linkID string) string {
	h := sha256.Sum256([]byte(linkID))
	return "sha256:" + hex.EncodeToString(h[:])
}

// AppGrant is a billing grant as the app it is bound to reads it.
type AppGrant struct {
	ID                string     `json:"id"`
	ClientID          string     `json:"client_id"`
	LinkRef           *string    `json:"link_ref"`
	Attributes        []Line     `json:"attributes"`
	Standing          bool       `json:"standing"`
	MaxUses           *int       `json:"max_uses"`
	SpendLimitCredits *int64     `json:"spend_limit_credits"`
	MaxCredits        *int64     `json:"max_credits"`
	ExpiresAt         *time.Time `json:"expires_at"`
	RevokedAt         *time.Time `json:"revoked_at"`
	Active            bool       `json:"active"`
}

// ErrGrantNotFound: no billing grant with that id is bound to this app.
var ErrGrantNotFound = errors.New("attribute marketplace: no such billing grant for this app")

// AppGrant reads a billing grant bound to this app, as the app.
func (c *Client) AppGrant(ctx context.Context, grantID string) (*AppGrant, error) {
	var out AppGrant
	err := c.doApp(ctx, http.MethodGet, "/api/v1/apps/me/attribute-billing-grants/"+url.PathEscape(grantID), nil, &out)
	var se *StatusError
	if errors.As(err, &se) && se.Status == http.StatusNotFound {
		return nil, ErrGrantNotFound
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// AppRevoke withdraws a billing grant bound to this app, as the app. It only
// ever stops payments: the app can neither mint nor widen a grant. Revoking
// one already revoked succeeds.
func (c *Client) AppRevoke(ctx context.Context, grantID string) error {
	err := c.doApp(ctx, http.MethodDelete, "/api/v1/apps/me/attribute-billing-grants/"+url.PathEscape(grantID), nil, nil)
	var se *StatusError
	if errors.As(err, &se) && se.Status == http.StatusNotFound {
		return ErrGrantNotFound
	}
	return err
}

// AppCatalogue lists the priced attributes, as the app (public price data).
func (c *Client) AppCatalogue(ctx context.Context) ([]Attribute, error) {
	var out struct {
		Attributes []Attribute `json:"attributes"`
	}
	if err := c.doApp(ctx, http.MethodGet, "/api/v1/attributes", nil, &out); err != nil {
		return nil, err
	}
	return out.Attributes, nil
}
