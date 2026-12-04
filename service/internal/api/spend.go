package api

// Spend tokens (acting-subject plan v2).
//
// Inbound: the runtime verifies a caller app's spend token and per-request
// proof and asserts the PAYING USER as X-Privasys-Peer-Payer (stripped from
// every request it did not verify). On the assistant surface that user is
// the acting user, so a harness carrying a spend token needs no
// on-behalf-of header; the header stays accepted during the dual run.
//
// Outbound: every call to the inference service names the person who pays,
// with a spend token Drive fetches for them from the identity provider (they
// allowed Drive to spend at sign-in): whoever searches, or whoever an
// assistant searches for; whoever asks for a digest; and a drive's owner for
// the indexing and summaries of its files. A call with nobody to pay is never
// sent (payerTransport).

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"enclave-os-mini/clients/go/spend"

	"github.com/Privasys/drive/service/internal/store"
)

// payerHeader is the runtime-asserted paying user (spend.HeaderPayer).
const payerHeader = spend.HeaderPayer

// spendSubjectKey carries the acting user for the outbound decoration.
type spendSubjectKey struct{}

// withSpendSubject marks ctx with the user whose credits a fleet call made
// under it should spend.
func withSpendSubject(ctx context.Context, sub string) context.Context {
	sub = strings.TrimSpace(sub)
	if sub == "" {
		return ctx
	}
	return context.WithValue(ctx, spendSubjectKey{}, sub)
}

func spendSubjectFrom(ctx context.Context) string {
	s, _ := ctx.Value(spendSubjectKey{}).(string)
	return s
}

var (
	spendOnce      sync.Once
	spendSignerVal *spend.Signer
)

// spendSigner returns the process-wide signer, armed from the runtime's
// environment (PRIVASYS_APP_ID, PRIVASYS_ISSUER) on first use; nil off
// platform.
func spendSigner() *spend.Signer {
	spendOnce.Do(func() {
		appID := os.Getenv("PRIVASYS_APP_ID")
		if appID == "" {
			return
		}
		s, err := spend.NewSigner(appID, spend.IssuerFromEnv(os.Getenv),
			spend.WithHTTPClient(&http.Client{Timeout: 15 * time.Second}))
		if err != nil {
			log.Printf("spend: signer disabled: %v", err)
			return
		}
		spendSignerVal = s
		log.Printf("spend: signer armed for app %s (key %s)", s.AppID(), s.Kid())
	})
	return spendSignerVal
}

// spender is the part of the spend signer a paid call needs.
type spender interface {
	Decorate(ctx context.Context, req *http.Request, sub string) error
	Forget(sub string)
}

// spendSource is the signer, or nil off the platform, where calls go out with
// no payer. Swappable in tests.
var spendSource = func() spender {
	if s := spendSigner(); s != nil {
		return s
	}
	return nil
}

var (
	errPayerUnknown = errors.New("could not check who pays for this: try again in a moment")
	// errSpendNotAllowed is read by people. Signing in again is where the
	// wallet asks them.
	errSpendNotAllowed = errors.New("this uses Privasys credits, and you have not allowed Drive to spend yours: " +
		"sign out of Drive, then sign in again and allow it in your Privasys Wallet")
)

// payerTransport puts the paying person's spend token on every call to the
// inference service, and sends nothing without one.
//
// A token outlives the consent behind it: once the person has withdrawn that,
// the service refuses the call, and it goes on doing so after they allow Drive
// again, because the cached token names the old consent. So a refused call
// drops the token and is repeated once with a new one. If there is none to be
// had, the person has not allowed it.
type payerTransport struct{ base http.RoundTripper }

func (t payerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	sp := spendSource()
	if sp == nil {
		return base.RoundTrip(req)
	}
	sub := spendSubjectFrom(req.Context())
	paid, err := payFor(sp, req, sub)
	if err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	resp, err := base.RoundTrip(paid)
	if err != nil || (resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden) ||
		(req.Body != nil && req.GetBody == nil) {
		return resp, err
	}
	sp.Forget(sub)
	again, err := payFor(sp, req, sub)
	if err == nil && req.GetBody != nil {
		again.Body, err = req.GetBody()
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	return base.RoundTrip(again)
}

// payFor is req with sub's spend token on it.
func payFor(sp spender, req *http.Request, sub string) (*http.Request, error) {
	if sub == "" {
		return nil, errors.New("spend: a call to the inference service named nobody to pay for it")
	}
	out := req.Clone(req.Context())
	ctx, cancel := context.WithTimeout(req.Context(), 10*time.Second)
	defer cancel()
	err := sp.Decorate(ctx, out, sub)
	if err != nil && !errors.Is(err, spend.ErrNoConsent) {
		log.Printf("spend: token for %.8s… unavailable: %v", sub, err)
		return nil, errPayerUnknown
	}
	return out, err
}

// inferenceError is how a failed call to the inference service is answered:
// with what to do about it when it was never paid for.
func inferenceError(err error) (int, error) {
	switch {
	case errors.Is(err, spend.ErrNoConsent):
		return http.StatusPaymentRequired, errSpendNotAllowed
	case errors.Is(err, errPayerUnknown):
		return http.StatusServiceUnavailable, errPayerUnknown
	default:
		return http.StatusBadGateway, err
	}
}

// handleSpendKeys serves the app's spend-key JWKS at spend.WellKnownPath.
func handleSpendKeys(w http.ResponseWriter, r *http.Request) {
	s := spendSigner()
	if s == nil {
		http.NotFound(w, r)
		return
	}
	s.ServeJWKS(w, r)
}

// errNoIndexPayer is why a tenant's files wait: nobody who owns it has allowed
// Drive to spend their credits, so there is no one to bill for indexing.
var errNoIndexPayer = errors.New("no owner has allowed Drive to spend their credits (privasys.id/account)")

// indexPayer names who pays for indexing a tenant's files: its owner, under
// the spending allowance they gave Drive at sign-in (the same allowance and
// monthly cap their own searches spend). A personal Drive has one owner; a
// shared workspace pays through its first owner in subject order, which is
// stable, so its bill does not wander between people from one file to the
// next.
//
// Indexing used to go out as Drive itself, billed to whoever runs the
// instance. That cannot work where the inference service answers to another
// control plane (a dev Drive using the shared CAI is unknown there, so every
// embedding came back 402), and it is the wrong party anyway: the files, and
// the choice to keep them searchable, are the owner's.
//
// Without a signer (off platform, tests) the calls stay as they were. An owner
// who has not allowed Drive to spend is errNoIndexPayer and their files wait; any
// other failure to get a token (the IdP unreachable) is returned as is, and
// the file waits the same way and is retried.
func (s *Server) indexPayer(ctx context.Context, tenantID string) (context.Context, error) {
	signer := spendSigner()
	if signer == nil {
		return ctx, nil
	}
	members, err := s.Store.ListMembers(ctx, tenantID)
	if err != nil {
		return ctx, err
	}
	sub, err := pickPayer(ctx, members, func(ctx context.Context, sub string) error {
		_, err := signer.Token(ctx, sub)
		return err
	})
	if err != nil {
		return ctx, err
	}
	return withSpendSubject(ctx, sub), nil
}

// pickPayer is the first owner, in the members' (subject) order, who has
// allowed Drive to spend. One who has not is passed over for the next; any
// other failure is returned, because it says nothing about the owner and
// trying the next would bill someone else for a transient fault.
func pickPayer(ctx context.Context, members []*store.Member, canPay func(context.Context, string) error) (string, error) {
	for _, m := range members {
		if m.Role != store.RoleOwner {
			continue
		}
		err := canPay(ctx, m.UserSub)
		if err == nil {
			return m.UserSub, nil
		}
		if !errors.Is(err, spend.ErrNoConsent) {
			return "", err
		}
	}
	return "", errNoIndexPayer
}
