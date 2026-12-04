package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"enclave-os-mini/clients/go/spend"

	"github.com/Privasys/drive/service/internal/config"
)

// fakeSpender stands in for the signer and the identity provider behind it:
// consent is the live consent's session ("" = none), cached the token kept.
type fakeSpender struct {
	consent, cached string
	down            bool
	fetched         int
	subs            []string
}

func (f *fakeSpender) Forget(string) { f.cached = "" }

func (f *fakeSpender) Decorate(_ context.Context, req *http.Request, sub string) error {
	f.subs = append(f.subs, sub)
	if f.cached == "" {
		f.fetched++
		if f.down {
			return errors.New("unreachable")
		}
		if f.consent == "" {
			return spend.ErrNoConsent
		}
		f.cached = f.consent
	}
	req.Header.Set(spend.HeaderToken, f.cached)
	return nil
}

// paidFleet is a Drive on an inference service that, like the real one's
// runtime, refuses a token whose consent has ended. It answers an accepted
// call 418, so a search that got there ends in 502.
func paidFleet(t *testing.T) (*Server, *fakeSpender, *[]string) {
	t.Helper()
	_, srv := newTestServer(t)
	sp := &fakeSpender{}
	var seen []string
	fleet := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := r.Header.Get(spend.HeaderToken)
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), "the question") {
			t.Errorf("the body did not arrive whole: %q", body)
		}
		seen = append(seen, tok)
		if tok != sp.consent {
			http.Error(w, "spend token revoked", http.StatusForbidden)
			return
		}
		http.Error(w, "accepted", http.StatusTeapot)
	}))
	t.Cleanup(fleet.Close)
	srv.InstallConfig(&config.Config{Mode: config.ModeSovereign, EmbeddingsBaseURL: fleet.URL, EmbeddingsModel: "m"})
	prev := spendSource
	t.Cleanup(func() { spendSource = prev })
	spendSource = func() spender { return sp }
	return srv, sp, &seen
}

// A search nobody agreed to pay for is refused on every surface, with what to
// do about it, and nothing of it reaches the inference service.
func TestSearchIsRefusedWithoutConsent(t *testing.T) {
	srv, sp, seen := paidFleet(t)
	for name, search := range map[string]func(context.Context) (searchResult, int, error){
		"own": func(ctx context.Context) (searchResult, int, error) {
			return srv.semanticSearch(ctx, "t", "the question", 5)
		},
		"scoped": func(ctx context.Context) (searchResult, int, error) {
			return srv.semanticSearchScoped(ctx, "t", "the question", 5)
		},
		"assistant": func(ctx context.Context) (searchResult, int, error) {
			return srv.assistantSearch(ctx, "user-1", "t", "the question", 5)
		},
	} {
		ctx := withSpendSubject(context.Background(), "user-1")
		if _, status, err := search(ctx); status != http.StatusPaymentRequired || !strings.Contains(err.Error(), "sign in again") {
			t.Fatalf("%s without consent: %d %v", name, status, err)
		}
		// Not knowing is not consent, and nor is naming nobody.
		sp.down = true
		if _, status, _ := search(ctx); status != http.StatusServiceUnavailable {
			t.Fatalf("%s with the identity provider down: %d", name, status)
		}
		sp.down = false
		if _, _, err := search(context.Background()); err == nil {
			t.Fatalf("%s naming nobody was answered", name)
		}
	}
	if len(*seen) != 0 {
		t.Fatalf("%d unpaid calls reached the inference service", len(*seen))
	}
	for _, sub := range sp.subs {
		if sub != "user-1" {
			t.Fatalf("asked about %q", sub)
		}
	}
}

// A withdrawn consent ends in Drive's own answer, and allowing it again works
// at once, though Drive still holds the old consent's token.
func TestSearchFollowsTheConsent(t *testing.T) {
	srv, sp, seen := paidFleet(t)
	search := func() int {
		_, status, _ := srv.semanticSearch(withSpendSubject(context.Background(), "user-1"), "t", "the question", 5)
		return status
	}
	sp.consent = "first"
	if got := search(); got != http.StatusBadGateway || len(*seen) != 1 {
		t.Fatalf("allowed: %d, calls %v", got, *seen)
	}
	sp.consent = ""
	if got := search(); got != http.StatusPaymentRequired {
		t.Fatalf("withdrawn: %d", got)
	}
	// Withdrawn and allowed again before the next search: the old token is
	// still the one in hand.
	sp.cached, sp.consent = "first", "second"
	*seen, sp.fetched = nil, 0
	if got := search(); got != http.StatusBadGateway || strings.Join(*seen, ",") != "first,second" || sp.fetched != 1 {
		t.Fatalf("allowed again: %d, calls %v, fetched %d", got, *seen, sp.fetched)
	}
	// A service that refuses the new token too is asked once more, not for ever.
	srv2, sp2, seen2 := paidFleet(t)
	sp2.cached, sp2.consent = "x", "y"
	spendSource = func() spender { return stubborn{sp2} }
	_, status, _ := srv2.semanticSearch(withSpendSubject(context.Background(), "user-1"), "t", "the question", 5)
	if status != http.StatusBadGateway || len(*seen2) != 2 {
		t.Fatalf("refused twice: %d, calls %v", status, *seen2)
	}
}

// stubborn never gets a token the service accepts.
type stubborn struct{ *fakeSpender }

func (stubborn) Forget(string) {}
