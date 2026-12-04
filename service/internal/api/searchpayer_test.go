package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"enclave-os-mini/clients/go/spend"

	"github.com/Privasys/drive/service/internal/config"
)

// A search nobody agreed to pay for is refused on every surface, and nothing
// of it reaches the inference service.
func TestSearchIsRefusedWithoutConsent(t *testing.T) {
	_, srv := newTestServer(t)
	calls := 0
	fleet := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		http.Error(w, "reached", http.StatusTeapot)
	}))
	t.Cleanup(fleet.Close)
	srv.InstallConfig(&config.Config{Mode: config.ModeSovereign, EmbeddingsBaseURL: fleet.URL, EmbeddingsModel: "m"})
	prev := maySpend
	t.Cleanup(func() { maySpend = prev })

	surfaces := map[string]func(context.Context) (searchResult, int, error){
		"own": func(ctx context.Context) (searchResult, int, error) { return srv.semanticSearch(ctx, "t", "q", 5) },
		"scoped": func(ctx context.Context) (searchResult, int, error) {
			return srv.semanticSearchScoped(ctx, "t", "q", 5)
		},
		"assistant": func(ctx context.Context) (searchResult, int, error) {
			return srv.assistantSearch(ctx, "user-1", "t", "q", 5)
		},
	}
	for name, search := range surfaces {
		ctx := withSpendSubject(context.Background(), "user-1")
		maySpend = func(_ context.Context, sub string) error {
			if sub != "user-1" {
				t.Errorf("%s: asked about %q", name, sub)
			}
			return spend.ErrNoConsent
		}
		if _, status, err := search(ctx); status != http.StatusPaymentRequired || err == nil || !strings.Contains(err.Error(), "sign in again") {
			t.Fatalf("%s without consent: %d %v", name, status, err)
		}
		// Not knowing is not consent either.
		maySpend = func(context.Context, string) error { return errors.New("unreachable") }
		if _, status, _ := search(ctx); status != http.StatusServiceUnavailable {
			t.Fatalf("%s with the identity provider down: %d", name, status)
		}
	}
	if calls != 0 {
		t.Fatalf("%d refused searches reached the inference service", calls)
	}
	maySpend = func(context.Context, string) error { return nil }
	if _, _, _ = srv.semanticSearch(withSpendSubject(context.Background(), "user-1"), "t", "q", 5); calls == 0 {
		t.Fatal("an allowed search did not reach the inference service")
	}
}
