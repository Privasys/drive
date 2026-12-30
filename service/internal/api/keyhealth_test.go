package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/drive/service/internal/config"
	"github.com/Privasys/drive/service/internal/vaultmek"
)

func TestKeyHealthSaysOneWord(t *testing.T) {
	fake := newPerHandleMEKs()
	var srv *Server
	ts := newFullServer(t, func(s *Server) { s.MEKs, srv = fake, s })
	setConfig := func(c *config.Config) {
		srv.cfgMu.Lock()
		srv.cfg = c
		srv.cfgMu.Unlock()
	}
	cfg := &config.Config{Mode: config.ModeSovereign}
	setConfig(cfg)

	ask := func() (int, string) {
		t.Helper()
		resp, body := doJSON(t, "GET", ts.URL+"/v1/key-health", "", "") // no credential
		if resp.Header.Get("Cache-Control") != "no-store" {
			t.Error("the answer may be cached on the way")
		}
		return resp.StatusCode, strings.TrimSpace(string(body))
	}
	expect := func(name string, code int, word string) {
		t.Helper()
		srv.keyHealth.at = time.Time{} // as if the kept answer had aged
		if c, b := ask(); c != code || b != `{"keys":"`+word+`"}` {
			t.Errorf("%s: %d %s, want %d %q", name, c, b, code, word)
		}
	}

	expect("no keys", http.StatusOK, "ok")
	tenantID := createTenantForSweep(t, ts)
	set := func(raw string) {
		t.Helper()
		cur, err := srv.Store.TenantMekRef(context.Background(), tenantID)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := srv.Store.ReplaceTenantMekRef(context.Background(), tenantID, cur, raw); err != nil || !ok {
			t.Fatalf("set: %t %v", ok, err)
		}
	}
	aged := func(d time.Duration) string {
		return vaultmek.RefJSON(vaultmek.Ref{Handle: sweepOldHandle, Endpoints: []string{"v0"}, RotatedAt: time.Now().Add(-d).Unix()})
	}
	const day = 24 * time.Hour
	set(aged(0))
	expect("a new key", http.StatusOK, "ok")
	set(aged(60*day - time.Hour))
	expect("30 days left", http.StatusOK, "ok")
	set(aged(60*day + time.Hour))
	expect("fewer than 30 days left", http.StatusOK, "attention")
	set(aged(100 * day))
	expect("past its end", http.StatusOK, "attention")
	set(vaultmek.RefJSON(vaultmek.Ref{Handle: sweepOldHandle, Endpoints: []string{"v0"}}))
	expect("age not known", http.StatusOK, "attention")

	// A renewal that fails is not left until the last month.
	srv.noteRotation(tenantID, errors.New("a vault is down"))
	set(aged(39 * day))
	expect("a failed renewal, just due", http.StatusOK, "ok")
	set(aged(41 * day))
	expect("a failed renewal, long due", http.StatusOK, "attention")
	srv.noteRotation(tenantID, nil)
	expect("long due, nothing failed", http.StatusOK, "ok")
	set(aged(100 * day))
	expect("past its end again", http.StatusOK, "attention")

	// The answer is kept for a while.
	set(aged(0))
	if _, b := ask(); !strings.Contains(b, "attention") {
		t.Errorf("computed again at once: %s", b)
	}
	expect("renewed", http.StatusOK, "ok")

	// The organisation key counts too.
	esc := *cfg
	esc.Mode, esc.OrgMEKRef = config.ModeEscrowed, aged(80*day)
	setConfig(&esc)
	expect("an old organisation key", http.StatusOK, "attention")
	setConfig(cfg)

	// Never "ok" when it cannot tell.
	set("not a record")
	expect("an unreadable record", http.StatusServiceUnavailable, "unknown")
	set(aged(0))
	setConfig(nil)
	expect("not configured", http.StatusServiceUnavailable, "unknown")
	setConfig(cfg)
	_ = srv.Store.DB.Close()
	expect("no database", http.StatusServiceUnavailable, "unknown")
}
