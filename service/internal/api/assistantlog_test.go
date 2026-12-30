package api

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Privasys/drive/service/internal/config"
)

// An accepted assistant naming a person by header is logged by route pattern
// and app, never by subject or by the caller's own text; a refused caller logs
// nothing; successful health checks stay out of the log.
func TestTheOnBehalfOfHeaderIsLoggedWithoutNames(t *testing.T) {
	_, srv := newTestServer(t)
	const app = "3a545cb7740e4d31839b7341359631a2"
	srv.InstallConfig(&config.Config{Mode: config.ModeSovereign, AssistantEnclaveMeasurement: app})
	h := loggingMiddleware(srv.Handler(""))
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	do := func(method, path, peer string, hdr map[string]string) string {
		out.Reset()
		req := httptest.NewRequest(method, path, strings.NewReader("{}"))
		req.Header.Set(peerVerifiedHeader, "true")
		req.Header.Set(peerAppIDHeader, peer)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		h.ServeHTTP(httptest.NewRecorder(), req)
		return out.String()
	}
	const named, payer = "person-one", "person-two"
	for name, c := range map[string]struct {
		hdr  map[string]string
		want string
	}{
		"header alone": {map[string]string{onBehalfOfHeader: named}, "spend_token=no"},
		"both agree":   {map[string]string{onBehalfOfHeader: named, payerHeader: named}, "spend_token=yes match=yes"},
		"both differ":  {map[string]string{onBehalfOfHeader: named, payerHeader: payer}, "spend_token=yes match=no"},
	} {
		got := do(http.MethodPost, "/api/v1/mcp/tools/read_file", app, c.hdr)
		if !strings.Contains(got, "app="+app) || !strings.Contains(got, c.want) ||
			!strings.Contains(got, `route="POST /api/v1/mcp/tools/{tool}"`) {
			t.Errorf("%s: %q", name, got)
		}
		if strings.Contains(got, named) || strings.Contains(got, payer) {
			t.Errorf("%s: a subject reached the log: %q", name, got)
		}
	}
	if got := do(http.MethodGet, "/api/v1/mcp/tools", app, nil); strings.Contains(got, "on-behalf-of") {
		t.Errorf("a call naming nobody: %q", got)
	}
	if got := do(http.MethodGet, "/api/v1/mcp/tools", "0000000000000000000000000000dead", map[string]string{onBehalfOfHeader: named}); strings.Contains(got, "on-behalf-of") {
		t.Errorf("a refused caller filled the log: %q", got)
	}
	if got := do(http.MethodGet, "/health", app, nil); got != "" {
		t.Errorf("a successful health check was logged: %q", got)
	}
}
