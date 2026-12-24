package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// The Drive UI, served from inside the attested image.
//
// The browser shell is a static Next.js export built into the image at
// WebDir, so the code a user runs is part of what the enclave's attestation
// covers; an unattested web host never gets to hand them a different page.
// Its paths are listed in the image's org.privasys.static-unsealed-prefixes
// label (service/Dockerfile), which lets the runtime serve these GET/HEAD
// loads in the clear before a sealed session exists. Everything else stays
// sealed.
//
// The UI learns where its backend is from window.__DRIVE_CFG__, which this
// file writes into each page per request, so one image serves every
// platform. It goes inline at the very top of <head>: Next's chunks are
// async scripts, cached as immutable, and a warm cache can run them before a
// separately fetched config script has, leaving the app with no backend. An adopter hostname in
// front of Drive is a gateway alias that rewrites Host to the platform
// hostname, so the host named here is always the one the wallet attests.

// webUIPaths are the static paths the export produces besides "/": the
// bundle, each page (with its index.txt, the payload Next fetches for a
// client-side navigation), the not-found page and the icons. Keep in step
// with the static-unsealed-prefixes label in service/Dockerfile.
var webUIPaths = []string{"/_next/", "/index.txt", "/l/", "/pick/", "/404", "/favicon/", "/favicon.svg"}

// mountWebUI adds the UI to mux when the image carries one; a build without
// WebDir (tests, a bare service) serves the API only.
func (s *Server) mountWebUI(mux *http.ServeMux) {
	if s.WebDir == "" {
		return
	}
	if fi, err := os.Stat(filepath.Join(s.WebDir, "index.html")); err != nil || fi.IsDir() {
		return
	}
	files := http.FileServer(http.Dir(s.WebDir))
	static := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/_next/static/") {
			// Content-hashed names: a new build never reuses one.
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	})
	for _, p := range webUIPaths {
		mux.Handle("GET "+p, static)
	}
	// The pages themselves, with the config written in.
	for route, file := range map[string]string{"/{$}": "index.html", "/l/{$}": "l/index.html", "/pick/{$}": "pick/index.html"} {
		page, err := os.ReadFile(filepath.Join(s.WebDir, filepath.FromSlash(file)))
		if err != nil {
			continue
		}
		var h http.Handler = s.webUIPage(page)
		if route == "/pick/{$}" {
			h = noFrames(h)
		}
		mux.Handle("GET "+route, s.toUIOrigin(h))
	}
	mux.Handle("GET /pick", s.toUIOrigin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := "/pick/"
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusPermanentRedirect)
	})))
	// Share links are /l?id=…#secret; the export's page is /l/. The browser
	// carries the fragment across the redirect.
	mux.Handle("GET /l", s.toUIOrigin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := "/l/"
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusPermanentRedirect)
	})))
	// Kept for pages a browser cached before the config went inline.
	mux.HandleFunc("GET /privasys-config.js", s.handleWebUIConfig)
}

// toUIOrigin sends a page asked for on the platform hostname to the
// configured UI origin, path and query kept (the browser keeps a link's
// #secret). A page that came on a direct name stays: the runtime hands the
// app the platform hostname as Host on every leg, so the leg, not the Host,
// says where the person is. The bundle and the API are left alone: only the
// pages a person opens move.
func (s *Server) toUIOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg := s.CurrentConfig()
		if cfg == nil || cfg.UIOrigin == "" || r.Header.Get(transportHeader) == "direct" {
			next.ServeHTTP(w, r)
			return
		}
		target := cfg.UIOrigin + r.URL.EscapedPath()
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusPermanentRedirect)
	})
}

// webUIPage serves one exported page with this request's config as the
// first thing in <head>.
func (s *Server) webUIPage(page []byte) http.Handler {
	head := []byte("<head>")
	at := bytes.Index(page, head)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		if at < 0 {
			_, _ = w.Write(page)
			return
		}
		cfg, _ := json.Marshal(s.webUIConfigFor(r)) // escapes <, > and &
		_, _ = w.Write(page[:at+len(head)])
		_, _ = w.Write([]byte("<script>window.__DRIVE_CFG__=" + string(cfg) + ";</script>"))
		_, _ = w.Write(page[at+len(head):])
	})
}

// webUIConfig is what the UI reads as window.__DRIVE_CFG__.
type webUIConfig struct {
	APIBase string `json:"apiBase"`
	AppID   string `json:"appId"`
	AppHost string `json:"appHost"`
	// LinkClientID is the OAuth client a link's visitor signs in with: the
	// one this instance binds billing grants to (oidc_client_id), so the
	// grant a link carries is spendable by that sign-in. Empty: the page's
	// own client.
	LinkClientID string `json:"linkClientId,omitempty"`
	// Audience is the audience the front asks privasys.id for (ui_audience).
	Audience string `json:"audience,omitempty"`
	// ClientID is the OAuth client the front signs in with (ui_client_id).
	ClientID string `json:"clientId,omitempty"`
	// OwnSubjects tells the front Drive signs people in with subjects of
	// its own (own_subjects): its key flow then names the account with
	// privasys.id's owner-binding statements, never a platform token.
	OwnSubjects bool `json:"ownSubjects,omitempty"`
}

var hostnameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

func (s *Server) webUIConfigFor(r *http.Request) webUIConfig {
	host := strings.ToLower(r.Host)
	if h, _, ok := strings.Cut(host, ":"); ok {
		host = h
	}
	if !hostnameRE.MatchString(host) {
		host = ""
	}
	out := webUIConfig{APIBase: controlPlaneFor(host), AppID: dashedAppID(s.Platform.AppID), AppHost: host}
	if cfg := s.CurrentConfig(); cfg != nil {
		out.LinkClientID = cfg.OIDCClientID
		out.Audience = cfg.UIAudience
		out.ClientID = cfg.UIClientID
		out.OwnSubjects = cfg.OwnSubjects
	}
	return out
}

func (s *Server) handleWebUIConfig(w http.ResponseWriter, r *http.Request) {
	body, _ := json.Marshal(s.webUIConfigFor(r))
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte("window.__DRIVE_CFG__=" + string(body) + ";\n"))
}

// controlPlaneFor names the control plane that runs the platform host. The
// runtime does not tell an app which control plane it answers to, so the
// platform's hostname conventions decide, and DRIVE_UI_API_BASE overrides
// both for any other platform.
func controlPlaneFor(host string) string {
	if v := strings.TrimRight(strings.TrimSpace(os.Getenv("DRIVE_UI_API_BASE")), "/"); strings.HasPrefix(v, "https://") {
		return v
	}
	if strings.HasSuffix(host, ".apps.test.privasys.org") {
		return "https://api.developer.test.privasys.org"
	}
	return "https://api.developer.privasys.org"
}

// dashedAppID writes a 32-hex app id in the 8-4-4-4-12 form the control
// plane's URLs use; anything else passes through.
func dashedAppID(id string) string {
	id = strings.ToLower(strings.TrimSpace(id))
	if len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "" {
		return id
	}
	return id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
}

// noFrames keeps a page out of every frame. The file picker is where a holder
// hands an app their files: drawn inside another site's frame, a click on it
// could be one the holder never meant (clickjacking). It opens as a top-level
// window only.
func noFrames(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		// The app that opened the picker receives the result through
		// window.opener, so the page must keep its opener.
		w.Header().Set("Cross-Origin-Opener-Policy", "unsafe-none")
		next.ServeHTTP(w, r)
	})
}
