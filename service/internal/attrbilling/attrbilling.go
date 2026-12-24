// Package attrbilling reaches the platform's attribute marketplace as Drive
// itself: the catalogue of disclosable attributes, and reading and withdrawing
// the billing grants made out to Drive.
//
// Every call carries Drive's attested app identity and no person's token. A
// sharer authorises a payment at the platform themselves, with their own
// session, made out to one link; Drive can read and withdraw such a grant,
// never mint or widen one, so it cannot charge an account that did not
// authorise the charge.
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

// doApp calls the marketplace authenticated as Drive's attested app
// identity. Drive holds no person's token and sends none.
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
