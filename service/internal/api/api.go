// Package api glues the storage primitives behind the Privasys Drive
// REST surface. The handlers are intentionally thin — every operation
// has a matching public function in the underlying packages so the
// manifest-tool surface (tools.go) can call them directly without going
// through HTTP.
package api

import (
	"enclave-os-mini/clients/go/spend"

	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/drive/service/internal/attrbilling"
	"github.com/Privasys/drive/service/internal/attrref"
	"github.com/Privasys/drive/service/internal/config"
	"github.com/Privasys/drive/service/internal/crypto"
	"github.com/Privasys/drive/service/internal/deptls"
	"github.com/Privasys/drive/service/internal/export"
	"github.com/Privasys/drive/service/internal/grants"
	"github.com/Privasys/drive/service/internal/manifest"
	"github.com/Privasys/drive/service/internal/notify"
	"github.com/Privasys/drive/service/internal/objectstore"
	"github.com/Privasys/drive/service/internal/oidc"
	"github.com/Privasys/drive/service/internal/platform"
	"github.com/Privasys/drive/service/internal/search"
	"github.com/Privasys/drive/service/internal/store"
	"github.com/Privasys/drive/service/internal/vaultmek"
)

// appGrantAudience is the aud an AppGrant envelope must carry.
const appGrantAudience = "privasys-drive"

// Server bundles the handlers + their dependencies.
type Server struct {
	Store    *store.Store
	Backend  objectstore.Backend
	Grants   *grants.Repo
	Verifier oidc.Verifier
	// KeyOwnerIssuer is the identity provider a person's key owner must be
	// at, the issuer Drive verifies sign-ins against (keyowner.go). Empty:
	// config.DefaultIssuer.
	KeyOwnerIssuer string
	// FormAnswers verifies the IdP's answer to a wallet form Drive sent
	// (formanswer.go). Nil refuses every answer.
	FormAnswers oidc.Verifier
	// OwnerBindings verifies privasys.id's owner-binding statement: the
	// account behind a person's Drive subject, stated once, at key set-up
	// (ownerbinding.go). Nil turns the route off.
	OwnerBindings oidc.Verifier
	MEK           []byte // single tenant MEK for `--dev`. Production: fetched per tenant from vault.

	// Revoked rejects tokens whose IdP session was revoked (long-lived
	// API keys). Nil disables the check.
	Revoked *oidc.RevokedSet

	// AttrRef reads the IdP's canonical attribute referential, which is
	// what tells a government-backed attribute key from the self-asserted
	// twin that answers the same question for free. Nil where no issuer is
	// configured, which is fail-closed everywhere an attribute can be
	// billed: a share requiring one is refused rather than stored at an
	// assurance nobody chose.
	AttrRef *attrref.Client

	// Proofs verifies the proof a visitor presents for a paid attribute
	// (the identity verifier's signed disclosure). Nil verifies nothing,
	// so no paid attribute ever counts as proven.
	Proofs ProofVerifier

	// MEKs provisions and loads per-tenant vault-held MEKs. Nil
	// disables vault-held tenant keys (tenants stay on the instance
	// MEK).
	MEKs MEKProvider

	// Platform is the enclave-manager environment (empty off-platform).
	Platform platform.Env
	// StateDir persists the instance config (the sealed /data volume on
	// the platform).
	StateDir string
	// DevMode relaxes the configure-authz role check (dev verifier runs
	// without platform roles).
	DevMode bool
	Version string
	// WebDir holds the UI's static export (webui.go); empty serves the API
	// only.
	WebDir string

	cfgMu sync.RWMutex
	cfg   *config.Config

	// uploads holds in-flight chunked upload sessions (large files
	// arrive as sequential sealed parts staged on /data).
	uploads uploadRegistry

	// The file picker (picks.go): per-holder rate limit and the control
	// plane lookups of the apps asking.
	pickLimiter  pickLimiter
	pickMu       sync.Mutex
	pickApps     map[string]pickAppEntry
	pickStaged   int64    // bytes reserved for staged save uploads (pickMu)
	pickInflight sync.Map // pick grant id -> an upload staging for it

	backendsOnce sync.Once
	backends     *tenantBackends

	// drain is the state of the drain_local_objects owner action.
	drain     *drainStatus
	drainOnce sync.Once

	// searchSem bounds concurrent grep searches per instance (D6).
	searchSem     chan struct{}
	searchSemOnce sync.Once

	// nodeWriteMu serialises tier-B content writes per node (key
	// tenant+node → *sync.Mutex). A file's manifest lives at a fixed key,
	// so the rev check, the manifest write and the row update must be one
	// critical section: without it a refused (stale) writer could still
	// overwrite the manifest that a winning writer just committed.
	nodeWriteMu sync.Map

	// objectMu guards Backend (the instance object store), which the
	// configure flow can swap when the owner sets object_backend. objectKey
	// dedupes rebuilds when the object config is unchanged.
	objectMu  sync.RWMutex
	objectKey string

	// fleetHTTP is the attested-dependency HTTP client for the
	// embeddings fleet, rebuilt by applyConfigSideEffects whenever the
	// pin changes. Nil when no dependency is configured (plain HTTPS).
	fleetMu   sync.Mutex
	fleetHTTP *http.Client
	fleetKey  string

	// notifier pushes wallet notifications via the control plane
	// (share requests/decisions). Nil off-platform or before configure.
	notifyMu sync.Mutex
	// decideMu takes share-request decisions one at a time (formanswer.go).
	decideMu sync.Mutex
	notifier *notify.Client

	// market talks to the attribute marketplace for the sharer who is
	// paying (catalogue, quote, billing grant). Nil off-platform or
	// before configure.
	marketMu sync.Mutex
	market   *attrbilling.Client
	// MarketIdentity, when set, replaces the app identity on Drive's own
	// marketplace calls (tests).
	MarketIdentity attrbilling.IdentityHeaders

	// rotationFails holds each tenant whose key rotation keeps failing, for
	// the operator (handleTenantKeyRecords). Since start only.
	rotationMu    sync.Mutex
	rotationFails map[string]rotationFailure

	// markerState is where the bucket's install mark stands
	// (installmarker.go).
	markerMu    sync.Mutex
	markerState string
	// linkFundMu makes "no other link carries this billing grant" and
	// storing the link that does one step (linkfunding.go).
	linkFundMu sync.Mutex

	// recVer caches per-issuer JWKS verifiers for recovery approvals.
	recVerMu sync.Mutex
	recVer   map[string]oidc.Verifier

	// bg tracks fire-and-forget background writes (access metrics) so a
	// shutdown — or a test — can drain them before the store closes.
	bg sync.WaitGroup
}

// WaitBackground blocks until in-flight background writes (access
// metrics) have drained. Call before closing the store.
func (s *Server) WaitBackground() { s.bg.Wait() }

// authVia records how a principal authenticated.
type authVia string

const (
	viaBearer    authVia = "bearer"    // platform OIDC at+jwt
	viaAppGrant  authVia = "appgrant"  // Ed25519 AppGrant token
	viaSealed    authVia = "sealed"    // session-relay sealed transport (X-Privasys-Sub)
	viaAssistant authVia = "assistant" // confidential-AI enclave acting for a user (§8.7 RAG)
	viaLink      authVia = "link"      // an open link's own secret, read-only (links_anon.go)
	viaLinks     authVia = "links"     // an app opening share links for a user (files.links)
)

// relaySubHeader is the relay-asserted subject. The enclave-os
// session-relay middleware strips any inbound value and sets it only
// from an authenticated sealed session, so a present value is
// trustworthy for data-plane attribution (it carries no roles, which
// is why it is never accepted for configure).
const relaySubHeader = "X-Privasys-Sub"

// On a direct name the runtime verifies the caller's bearer itself, removes
// it and asserts the same X-Privasys-Sub, stamping how the request came
// (X-Privasys-Transport) and how the person signed in
// (X-Privasys-Attestation-Level: "verified" for the wallet, "unverified"
// for a passkey or a federated sign-in). The runtime strips any inbound
// value of both, so they are trustworthy inside the enclave.
const (
	transportHeader        = "X-Privasys-Transport"
	attestationLevelHeader = "X-Privasys-Attestation-Level"
)

// Attested-peer identity published by enclave-os after it verifies an inbound
// mutual-RA-TLS caller against this app's allowed-callers policy. Trustworthy
// inside the enclave because enclave-os strips the whole X-Privasys-Peer-*
// namespace from any request that did not pass verification, then sets these
// itself (see verifyAttestedAssistant).
const (
	peerVerifiedHeader    = "X-Privasys-Peer-Verified"
	peerAppIDHeader       = "X-Privasys-Peer-App-Id"
	peerImageDigestHeader = "X-Privasys-Peer-Image-Digest"
)

// onBehalfOfHeader names the acting user on the assistant-enclave path
// (§8.7 RAG-in-enclave). It is trusted ONLY once the assistant-enclave
// attested identity has been verified (verifyAttestedAssistant); on every other
// path the acting subject comes from the caller's own identity, so a
// forged value here is ignored.
const onBehalfOfHeader = "X-Privasys-On-Behalf-Of"

// Principal is an authenticated caller: a platform user (OIDC bearer or
// sealed-transport session) or a third-party app presenting an
// AppGrant token.
type Principal struct {
	Sub   string
	Via   authVia
	ID    *oidc.Identity   // non-nil for users
	Grant *grants.Grant    // non-nil for app principals
	Env   *grants.Envelope // non-nil for app principals
	// Bearer is the caller's raw platform token, kept for the bearer
	// path alone. Funding a recipient's attribute disclosure is an act
	// the control plane attributes to the caller's OWN account, which it
	// resolves from the token, so Drive has to present the caller's
	// token rather than its app identity. Empty on every other path,
	// which is why a sealed-session sharer cannot fund a share.
	Bearer string
	// AIGrant marks an assistant principal that came from a files.ai grant
	// rather than the trusted assistant enclave: it acts for the holder who
	// minted the grant, may read and search their AI scope, and nothing more
	// (no open_link, no settings changes).
	AIGrant bool
	// Guest marks a person who signed in without the Privasys Wallet: they
	// open what was shared with them and own nothing. A drive of one's own
	// belongs to a Privasys account, which the wallet holds and pays from.
	Guest bool
	// Link marks a reader who holds an open link and nothing else
	// (links_anon.go): Grant is the link, and only reading beneath it passes.
	Link bool
}

// IsUser reports whether p is a user (OIDC bearer or sealed session).
func (p *Principal) IsUser() bool { return p.ID != nil }

// IsAssistant reports whether p is the confidential-AI assistant enclave
// acting on behalf of a user (§8.7 RAG-in-enclave). Such a principal may
// run only the AI-scoped RAG surface: it reads the tenant's AI-scoped node
// set and the shares the user opened through it, and its one act is
// open_link, which gives the user what clicking the link would
// (assistantshares.go). It never writes content.
func (p *Principal) IsAssistant() bool { return p.Via == viaAssistant }

// IsLinksAssistant reports whether p is an app acting for a user under a
// files.links grant. It is not an assistant principal: every assistant and
// user gate refuses it, and only open_link, list_shares and reading inside
// the shares it opened let it in.
func (p *Principal) IsLinksAssistant() bool { return p.Via == viaLinks }

// SetConfig installs (and persists) the instance configuration.
func (s *Server) SetConfig(c *config.Config) error {
	if c.EmbeddingsDependency != "" {
		if _, err := deptls.ParseDependencySet(c.EmbeddingsDependency); err != nil {
			return fmt.Errorf("embeddings_dependency: %w", err)
		}
	}
	if err := c.Save(s.StateDir); err != nil {
		return err
	}
	s.cfgMu.Lock()
	prev := s.cfg
	s.cfg = c
	s.cfgMu.Unlock()
	s.applyConfigSideEffects(c)
	s.recordAllSoon()
	// An embedding-space change (model cutover or upgrade) schedules the
	// background reindex: indexed files flip to pending and the sweep
	// re-embeds them into the new space. Boot-time re-apply goes through
	// InstallConfig and never triggers this (prev == nil here means the
	// FIRST configure of a fresh instance, where nothing is indexed yet
	// anyway — resetting is a no-op).
	if embedSpaceOf(prev) != embedSpaceOf(c) {
		if n, err := s.Store.ResetIndexedForReindex(context.Background()); err == nil && n > 0 {
			log.Printf("search: embedding space changed (%s -> %s), %d files scheduled for reindex",
				embedSpaceOf(prev), embedSpaceOf(c), n)
			s.indexer() // ensure the sweep goroutine is running
		}
	}
	return nil
}

// embedSpaceOf mirrors activeEmbedder's space selection for a config.
func embedSpaceOf(c *config.Config) string {
	if c != nil && c.EmbeddingsBaseURL != "" {
		model := c.EmbeddingsModel
		if model == "" {
			model = "qwen3-embedding-0.6b"
		}
		return (&search.FleetEmbedder{Model: model}).Space()
	}
	return search.LocalEmbedder{}.Space()
}

// InstallConfig sets the in-memory config without persisting (boot-time
// re-apply of an already-persisted config).
func (s *Server) InstallConfig(c *config.Config) {
	s.cfgMu.Lock()
	s.cfg = c
	s.cfgMu.Unlock()
	s.applyConfigSideEffects(c)
	s.recordAllSoon()
}

// applyConfigSideEffects wires config-driven runtime behaviour. With a
// control-plane base URL configured, the vault client self-heals stale
// attestation tokens via the app's manager-minted identity; with an
// embeddings dependency pinned, the fleet HTTP client is (re)built to
// dial RA-TLS and refuse any peer that is not the pinned identity.
func (s *Server) applyConfigSideEffects(c *config.Config) {
	if c == nil {
		return
	}
	// The instance object backend is owner-configured (the platform
	// injects no operator env), so a fresh/changed object_backend rebuilds
	// s.Backend here — independent of the control-plane settings below.
	s.applyObjectBackend(c)
	// The user-bearer audience list (the built-in default when unset).
	if v, ok := s.Verifier.(*oidc.JWKSVerifier); ok {
		v.SetAudience(c.OIDCAudience, !c.OIDCAudienceLogOnly)
	}
	if c.MgmtBaseURL == "" {
		return
	}
	var v *vaultmek.Client
	if vc, ok := s.MEKs.(*vaultmek.Client); ok && vc != nil {
		v = vc
		if r := v.MgmtTokenRefresher(c.MgmtBaseURL); r != nil {
			v.SetTokenRefresher(r)
		}
	}
	s.notifyMu.Lock()
	s.notifier = nil // rebuilt lazily against the (possibly new) base URL
	s.notifyMu.Unlock()
	s.fleetMu.Lock()
	defer s.fleetMu.Unlock()
	key := fmt.Sprintf("%s|%t", c.EmbeddingsDependency, c.EmbeddingsAllowDebug)
	if key == s.fleetKey {
		return
	}
	s.fleetHTTP, s.fleetKey = nil, key
	if c.EmbeddingsDependency == "" || v == nil {
		return
	}
	set, err := deptls.ParseDependencySet(c.EmbeddingsDependency)
	if err != nil {
		// SetConfig validates before persisting; a bad stored set stays
		// fail-closed (no client => fleet calls error, files park).
		log.Printf("search: embeddings_dependency invalid, fleet dialling disabled: %v", err)
		return
	}
	s.fleetHTTP = deptls.NewHTTPClient(set, v.AttestationCredentials, c.EmbeddingsAllowDebug)
}

// Notifier returns the wallet-push client, building it lazily from the
// current config's control-plane base URL and the app's manager-minted
// identity. Nil when either is unavailable (off-platform / unconfigured):
// notifications degrade to silence, never to an error.
func (s *Server) Notifier() *notify.Client {
	s.notifyMu.Lock()
	defer s.notifyMu.Unlock()
	if s.notifier != nil {
		return s.notifier
	}
	cfg := s.CurrentConfig()
	if cfg == nil || cfg.MgmtBaseURL == "" {
		return nil
	}
	v, ok := s.MEKs.(*vaultmek.Client)
	if !ok || v == nil {
		return nil
	}
	s.notifier = notify.New(cfg.MgmtBaseURL, v.AppIdentityHeaders)
	return s.notifier
}

// fleetClient returns the pinned attested-dependency HTTP client, or
// nil when no pin is configured.
func (s *Server) fleetClient() *http.Client {
	s.fleetMu.Lock()
	defer s.fleetMu.Unlock()
	return s.fleetHTTP
}

// CurrentConfig returns the active config, or nil before configure.
func (s *Server) CurrentConfig() *config.Config {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.cfg
}

// Handler returns the full HTTP surface: health/status/configure, the
// REST API under /v1, the manifest tools under /tools, and the manifest
// document endpoints.
func (s *Server) Handler(manifestPath string) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/v1/", s.Routes())
	mux.Handle("/tools/", s.Tools())
	// Manifest actions live at the top level (the manifest contract's
	// /actions/<name> + /actions/<name>/status), NOT under /v1: the first
	// cut registered them inside the /v1 sub-mux and the runtime answered
	// 404 for the drain. Point 1 (bucket move): drain the sealed-volume
	// object store into the configured bucket — owner action + status.
	mux.Handle("POST /actions/drain_local_objects", s.configureAuth(s.handleDrainLocalObjects))
	// Status tools are invoked like any tool (POST) by the action runner and
	// read with GET by hand: accept both.
	mux.Handle("/actions/drain_local_objects/status", s.configureAuth(s.handleDrainStatus))
	// MCP shim for the confidential-AI agent (§8.7 RAG-in-enclave).
	mux.Handle("GET /api/v1/mcp/tools", s.auth(s.handleMCPList))
	mux.Handle("POST /api/v1/mcp/tools/{tool}", s.auth(s.handleMCPCall))
	mux.Handle("GET /api/v1/mcp/ai-scope", s.auth(s.handleMCPAIScope))
	mux.Handle("GET /api/v1/mcp/settings", s.auth(s.handleMCPSettingsGet))
	mux.Handle("PUT /api/v1/mcp/settings", s.auth(s.handleMCPSettingsPut))
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("GET /readiness", s.handleReadiness)
	// Spend-key JWKS (spend.go): the identity provider fetches it from this
	// origin before issuing Drive a spend token for a user.
	mux.HandleFunc("GET "+spend.WellKnownPath, handleSpendKeys)
	// The wallet checks a form is Drive's own and still open before it
	// shows the buttons (formanswer.go). Top level, not under /v1.
	mux.HandleFunc("GET /.well-known/privasys/app-form", s.handleFormOpen)
	mux.HandleFunc("GET /status", s.handleStatus)
	mux.Handle("POST /status", s.auth(s.handleStatusTool))
	mux.Handle("POST /configure", s.configureAuth(s.handleConfigure))
	if manifestPath != "" {
		mux.HandleFunc("GET /privasys.json", func(w http.ResponseWriter, r *http.Request) {
			http.ServeFile(w, r, manifestPath)
		})
		mux.Handle("/mcp/", legacyToolCatalog(manifestPath))
	}
	s.mountWebUI(mux)
	return loggingMiddleware(mux)
}

// Routes returns the HTTP handler with all REST routes mounted under /v1.
func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /v1/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	mux.Handle("GET /v1/me", s.auth(s.handleMe))
	mux.Handle("POST /v1/me/tenant", s.auth(s.handleEnsurePersonalTenant))
	mux.Handle("POST /v1/me/tenant/key", s.auth(s.handleTenantKey))
	mux.Handle("POST /v1/me/tenant/key/revault", s.auth(s.handleTenantKeyRevault))
	// Operator re-keying of per-tenant MEKs onto a new constellation without
	// the tenants present (see tenantkeysweep.go).
	mux.Handle("GET /v1/admin/tenant-keys/pending", s.configureAuth(s.handleTenantKeysPending))
	mux.Handle("POST /v1/admin/tenant-keys/pending", s.configureAuth(s.handleTenantKeysPending))
	mux.Handle("POST /v1/admin/tenant-keys/resweep", s.configureAuth(s.handleTenantKeysResweep))
	mux.Handle("GET /v1/admin/audit/summary", s.configureAuth(s.handleAuditSummary))
	mux.Handle("GET /v1/admin/counts", s.configureAuth(s.handleOperatorCounts))
	mux.Handle("POST /v1/admin/counts", s.configureAuth(s.handleOperatorCounts))
	mux.Handle("GET /v1/admin/tenant-keys/records", s.configureAuth(s.handleTenantKeyRecords))
	mux.Handle("POST /v1/admin/tenant-keys/records", s.configureAuth(s.handleTenantKeyRecords))
	mux.Handle("GET /v1/shared", s.auth(s.handleSharedWithMe))
	// Attribute marketplace, for the sharer choosing what to require.
	mux.Handle("GET /v1/attributes", s.auth(s.handleAttributeCatalogue))
	mux.Handle("POST /v1/attributes/quote", s.auth(s.handleAttributeQuote))
	mux.Handle("GET /v1/attributes/offer", s.auth(s.handleAttributeOffer))
	mux.Handle("POST /v1/tenants", s.auth(s.handleCreateTenant))
	mux.Handle("POST /v1/tenants/{tenantID}/members", s.auth(s.handleAddMember))
	mux.Handle("GET /v1/tenants/{tenantID}/members", s.auth(s.handleListMembers))
	mux.Handle("PATCH /v1/tenants/{tenantID}/members/{sub}", s.auth(s.handleSetMemberRole))
	mux.Handle("DELETE /v1/tenants/{tenantID}/members/{sub}", s.auth(s.handleRemoveMember))
	mux.Handle("POST /v1/tenants/{tenantID}/folders", s.auth(s.handleCreateFolder))
	mux.Handle("GET /v1/tenants/{tenantID}/folders/{folderID}", s.linkReader(s.handleListFolder))
	mux.Handle("GET /v1/tenants/{tenantID}/root", s.auth(s.handleListRoot))
	mux.Handle("POST /v1/tenants/{tenantID}/files", s.auth(s.handleUploadFile))
	// Chunked uploads: large files arrive as an upload session with
	// sequential parts, finalized through the same seal path.
	mux.Handle("POST /v1/tenants/{tenantID}/uploads", s.auth(s.handleCreateUpload))
	mux.Handle("PUT /v1/tenants/{tenantID}/uploads/{uploadID}/chunks/{index}", s.auth(s.handleUploadPart))
	mux.Handle("POST /v1/tenants/{tenantID}/uploads/{uploadID}/finalize", s.auth(s.handleFinalizeUpload))
	mux.Handle("DELETE /v1/tenants/{tenantID}/uploads/{uploadID}", s.auth(s.handleAbortUpload))
	mux.Handle("GET /v1/tenants/{tenantID}/files/{fileID}", s.linkReader(s.handleDownloadFile))
	// A selection of files and folders leaves as one ZIP, built in the
	// enclave: a browser cannot write a folder tree to disk itself.
	mux.Handle("POST /v1/tenants/{tenantID}/download.zip", s.linkReader(s.handleDownloadZip))
	mux.Handle("GET /v1/links/{linkID}/view", s.linkReader(s.handleViewLink))
	mux.Handle("GET /v1/tenants/{tenantID}/metrics", s.auth(s.handleTenantMetrics))
	// Conversations in Drive (§8.7).
	mux.Handle("POST /v1/tenants/{tenantID}/conversations", s.auth(s.handleCreateConversation))
	mux.Handle("GET /v1/tenants/{tenantID}/conversations", s.auth(s.handleListConversations))
	mux.Handle("GET /v1/tenants/{tenantID}/conversations/{convID}", s.auth(s.handleGetConversation))
	mux.Handle("DELETE /v1/tenants/{tenantID}/conversations/{convID}", s.auth(s.handleDeleteConversation))
	mux.Handle("POST /v1/tenants/{tenantID}/conversations/{convID}/turns", s.auth(s.handleAppendTurn))
	mux.Handle("POST /v1/tenants/{tenantID}/conversations/{convID}/attach", s.auth(s.handleAttachToConversation))
	// Folder tree + Memory (§8.7).
	mux.Handle("GET /v1/tenants/{tenantID}/tree", s.auth(s.handleFolderTree))
	mux.Handle("GET /v1/tenants/{tenantID}/folders/{folderID}/tree", s.auth(s.handleFolderTree))
	mux.Handle("GET /v1/tenants/{tenantID}/memory", s.auth(s.handleGetMemory))
	mux.Handle("POST /v1/tenants/{tenantID}/memory", s.auth(s.handleWriteMemory))
	mux.Handle("POST /v1/tenants/{tenantID}/conversations/{convID}/finalize", s.auth(s.handleFinalizeConversation))
	// Links, graph & wiki-lint (§8.7).
	mux.Handle("GET /v1/tenants/{tenantID}/graph", s.auth(s.handleGraph))
	mux.Handle("GET /v1/tenants/{tenantID}/nodes/{nodeID}/backlinks", s.auth(s.handleBacklinks))
	mux.Handle("GET /v1/tenants/{tenantID}/lint", s.auth(s.handleLint))
	// AI scope (§8.7): enable/disable/list the assistant's subtree grants.
	mux.Handle("POST /v1/tenants/{tenantID}/nodes/{nodeID}/ai-scope", s.auth(s.handleEnableAI))
	mux.Handle("DELETE /v1/tenants/{tenantID}/nodes/{nodeID}/ai-scope", s.auth(s.handleDisableAI))
	mux.Handle("GET /v1/tenants/{tenantID}/ai-scope", s.auth(s.handleListAIScope))
	// Whole-Drive assistant scope (tenant-wide grant).
	mux.Handle("POST /v1/tenants/{tenantID}/ai-scope/all", s.auth(s.handleEnableAIAll))
	mux.Handle("DELETE /v1/tenants/{tenantID}/ai-scope/all", s.auth(s.handleDisableAIAll))
	mux.Handle("DELETE /v1/tenants/{tenantID}/nodes/{nodeID}", s.auth(s.handleDeleteNode))
	mux.Handle("POST /v1/tenants/{tenantID}/nodes/{nodeID}/move", s.auth(s.handleMoveNode))

	// Semantic index: per-tenant search + node searchability toggle +
	// the agentic retrieval legs (doc tree, whole-section reads).
	mux.Handle("GET /v1/tenants/{tenantID}/search", s.auth(s.handleSearch))
	mux.Handle("PUT /v1/tenants/{tenantID}/nodes/{nodeID}/indexing", s.auth(s.handleSetIndexing))
	mux.Handle("PUT /v1/tenants/{tenantID}/nodes/{nodeID}/summaries", s.auth(s.handleSetSummaries))
	mux.Handle("GET /v1/tenants/{tenantID}/files/{fileID}/tree", s.auth(s.handleDocTree))
	mux.Handle("GET /v1/tenants/{tenantID}/files/{fileID}/sections/{sectionID}", s.auth(s.handleReadSection))
	mux.Handle("PUT /v1/tenants/{tenantID}/nodes/{nodeID}/acl", s.auth(s.handleSetNodeACL))
	mux.Handle("GET /v1/tenants/{tenantID}/nodes/{nodeID}/permissions", s.auth(s.handleNodePermissions))
	mux.Handle("GET /v1/tenants/{tenantID}/nodes/{nodeID}/subtree", s.auth(s.handleSubtreeStats))
	mux.Handle("GET /v1/tenants/{tenantID}/nodes/{nodeID}/path", s.auth(s.handleNodePath))
	// Wallet-facing capability endpoint: the ownership boundary is derived
	// from the authenticated user, so this route carries no tenant.
	// Tier B (plans/drive-as-remote-disk.md): revision-fenced content
	// replace (D1), path addressing (D2), and grant lookup by key (D7).
	// Range reads (D4) ride the existing download route.
	mux.Handle("PUT /v1/tenants/{tenantID}/nodes/{nodeID}/content", s.auth(s.handleReplaceContent))
	// File history: what a file held before, and putting it back.
	mux.Handle("GET /v1/tenants/{tenantID}/nodes/{nodeID}/versions", s.auth(s.handleListVersions))
	mux.Handle("GET /v1/tenants/{tenantID}/nodes/{nodeID}/versions/{rev}", s.auth(s.handleReadVersion))
	mux.Handle("POST /v1/tenants/{tenantID}/nodes/{nodeID}/versions/{rev}/restore", s.auth(s.handleRestoreVersion))
	// What changed between two revisions, compared inside the enclave.
	mux.Handle("GET /v1/tenants/{tenantID}/nodes/{nodeID}/diff", s.auth(s.handleDiffVersions))
	mux.Handle("POST /v1/tenants/{tenantID}/nodes/{nodeID}/append", s.auth(s.handleAppendContent))
	mux.Handle("GET /v1/tenants/{tenantID}/path", s.auth(s.handleStatPath))
	mux.Handle("PUT /v1/tenants/{tenantID}/path", s.auth(s.handleWritePath))
	mux.HandleFunc("GET /v1/grants/mine", s.handleGrantsMine)

	mux.Handle("POST /v1/capabilities", s.auth(s.handleCreateCapability))
	// The holder-facing pair. Same contract as the mint, tenant derived from
	// the authenticated user, so the wallet can show and end what it granted
	// without ever naming an ownership boundary. See capabilities_holder.go.
	mux.Handle("GET /v1/capabilities", s.auth(s.handleListCapabilities))
	// The file picker (picks.go): the holder chooses in Drive's page, the
	// app uses what was chosen, once, as an attested caller.
	mux.Handle("GET /v1/picks/apps/{appID}", s.auth(s.handlePickApp))
	mux.Handle("POST /v1/picks", s.auth(s.handleCreatePick))
	mux.HandleFunc("GET /v1/pick/{grantID}/content", s.handlePickDownload)
	mux.HandleFunc("PUT /v1/pick/{grantID}/content", s.handlePickUpload)
	// The holder's window onto the folders apps keep for them (appfolders.go).
	mux.Handle("GET /v1/app-folders", s.auth(s.handleAppFolders))
	mux.Handle("GET /v1/app-folders/{app}/files", s.auth(s.handleAppFolderFiles))
	mux.Handle("DELETE /v1/app-folders/{app}/files", s.auth(s.handleAppFolderFiles))
	mux.Handle("DELETE /v1/capabilities/{capabilityID}", s.auth(s.handleRevokeCapability))
	mux.Handle("POST /v1/tenants/{tenantID}/nodes/{nodeID}/grants", s.auth(s.handleCreateGrant))
	mux.Handle("DELETE /v1/tenants/{tenantID}/grants/{grantID}", s.auth(s.handleRevokeGrant))
	// Share links: owner mints/lists on a node (revoke reuses the grant
	// route above, since a link is a grant); the recipient resolves and
	// redeems by link id after signing in.
	mux.Handle("POST /v1/tenants/{tenantID}/nodes/{nodeID}/links", s.auth(s.handleCreateLink))
	mux.Handle("GET /v1/tenants/{tenantID}/nodes/{nodeID}/links", s.auth(s.handleListLinks))
	mux.Handle("POST /v1/tenants/{tenantID}/links/{linkID}/billing-grant", s.auth(s.handleRearmLinkBilling))
	// Deliberately unauthenticated: the visitor needs the link's billing
	// grant to build the sign-in that would authenticate them (see
	// handlePreviewLink). The link secret is the authority.
	mux.HandleFunc("POST /v1/links/{linkID}/preview", s.handlePreviewLink)
	// The same view on the public surface (declared in privasys.json), keyed
	// by the preview key so the secret never crosses the clear leg.
	mux.HandleFunc("POST /v1/public/links/preview", s.handlePublicLinkPreview)
	mux.Handle("POST /v1/links/{linkID}/resolve", s.auth(s.handleResolveLink))
	mux.Handle("POST /v1/links/{linkID}/redeem", s.auth(s.handleRedeemLink))
	// The sharer's answer from the wallet: the IdP's answer token is the
	// authority, not a Drive sign-in (formanswer.go); it arrives on the wallet's RA-TLS leg (attested), never the public one.
	mux.HandleFunc("POST /v1/link-requests/answer", s.handleFormAnswer)
	mux.Handle("GET /v1/tenants/{tenantID}/link-requests", s.auth(s.handleListLinkRequests))
	mux.Handle("POST /v1/tenants/{tenantID}/link-requests/{reqID}/{decision}", s.auth(s.handleDecideLinkRequest))
	mux.Handle("GET /v1/tenants/{tenantID}/changes", s.auth(s.handleChangesV2))
	mux.Handle("GET /v1/tenants/{tenantID}/quota", s.auth(s.handleQuota))
	// Apps with access (user model): the app grants on this tenant.
	mux.Handle("GET /v1/tenants/{tenantID}/apps", s.auth(s.handleListApps))
	// Workspace snapshot export: the working tree rebuilt from its manifest.
	mux.Handle("GET /v1/tenants/{tenantID}/nodes/{nodeID}/workspace.zip", s.auth(s.handleWorkspaceZip))
	mux.Handle("GET /v1/tenants/{tenantID}/audit", s.auth(s.handleAudit))
	mux.Handle("POST /v1/tenants/{tenantID}/recover", s.auth(s.handleRecoverTenant))
	mux.Handle("POST /v1/tenants/{tenantID}/recover/{recoveryID}/approve", s.auth(s.handleApproveRecovery))
	mux.Handle("GET /v1/tenants/{tenantID}/recover/{recoveryID}", s.auth(s.handleRecoveryStatus))
	mux.Handle("POST /v1/tenants/{tenantID}/exports", s.auth(s.handleExport))

	mux.Handle("PUT /v1/tenants/{tenantID}/bucket-cred", s.auth(s.handleSetBucketCred))
	mux.Handle("GET /v1/tenants/{tenantID}/bucket-cred", s.auth(s.handleGetBucketCred))
	mux.Handle("DELETE /v1/tenants/{tenantID}/bucket-cred", s.auth(s.handleDeleteBucketCred))

	return mux
}

// auth authenticates the caller: `Bearer <oidc token>` for users,
// `AppGrant <envelope>.<sig>` for third-party apps holding a grant, the
// attested identity of an assistant enclave acting for a user, or
// the relay-asserted `X-Privasys-Sub` for a session-relay sealed
// session (browser / wallet). The sealed identity is trustworthy
// because the enclave-os middleware in front of the app strips any
// inbound value and sets it only from an authenticated session; it
// carries no roles, so it is a data-plane identity (never configure).
func (s *Server) auth(next func(http.ResponseWriter, *http.Request, *Principal)) http.Handler {
	next = s.refuseRetired(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		switch {
		case strings.HasPrefix(h, "Bearer "):
			if isPlatformToken(strings.TrimPrefix(h, "Bearer ")) {
				http.Error(w, "a platform sign-in token is not accepted by an app", http.StatusBadRequest)
				return
			}
			id, err := s.Verifier.Verify(r.Context(), strings.TrimPrefix(h, "Bearer "))
			if err != nil {
				http.Error(w, "invalid token: "+err.Error(), http.StatusUnauthorized)
				return
			}
			if s.Revoked.Has(id.SID) {
				http.Error(w, "credential revoked", http.StatusUnauthorized)
				return
			}
			next(w, r, &Principal{Sub: id.Sub, Via: viaBearer, ID: id,
				Bearer: strings.TrimPrefix(h, "Bearer ")})
		case strings.HasPrefix(h, "AppGrant "):
			p, err := s.verifyAppGrant(r, strings.TrimSpace(strings.TrimPrefix(h, "AppGrant ")))
			if err != nil {
				http.Error(w, "invalid app grant: "+err.Error(), http.StatusUnauthorized)
				return
			}
			next(w, r, p)
		case strings.EqualFold(r.Header.Get(peerVerifiedHeader), "true"):
			// Attested sibling enclave acting for a user (§8.7 final form).
			// Checked BEFORE the sealed-session case: this caller presents no
			// Authorization header and no X-Privasys-Sub, so it would
			// otherwise fall through — and it must never be mistaken for a
			// browser session, since it names its user with a different
			// header and gets the restricted AI-scoped surface.
			p, err := s.verifyAttestedAssistant(r)
			if err != nil {
				http.Error(w, "invalid attested caller: "+err.Error(), http.StatusUnauthorized)
				return
			}
			next(w, r, p)
		case r.Header.Get(relaySubHeader) != "":
			sub := r.Header.Get(relaySubHeader)
			guest := r.Header.Get(transportHeader) == "direct" && r.Header.Get(attestationLevelHeader) != "verified"
			next(w, r, &Principal{Sub: sub, Via: viaSealed, ID: &oidc.Identity{Sub: sub, Issuer: "session-relay"}, Guest: guest})
		default:
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}
	})
}

// verifyAppGrant checks an AppGrant token end-to-end: signature (against
// the embedded key), envelope validity window and audience, then the
// persisted grant row — active, same tenant/node, and the signing key
// matches the one the grant was bound to at creation.
//
// A grant is a holder-of-key capability whose binding the data owner fixed
// at approval time, after verifying the recipient enclave: the wallet is the
// attestation-verification point and Drive the enforcement point. The key
// alone never admits a caller. An app credential is honoured only from an
// attested caller: one that presented a TEE-bound client certificate, which
// enclave-os verified against this app's allowed callers and republished as
// X-Privasys-Peer-* (stripped from every unverified request, so unforgeable
// inside the enclave). The grant's subject must name that workload, so a
// key that leaked out of its enclave, or a grant approved for one app and
// presented by another, is refused. Users need none of this: their own
// credential (bearer or sealed session) is checked on its own terms.
func (s *Server) verifyAppGrant(r *http.Request, tok string) (*Principal, error) {
	g, env, err := s.verifyAppGrantToken(r, tok)
	if err != nil {
		return nil, err
	}
	// A pick grant (picks.go) is single use and answers only on its own
	// route, which consumes it. Accepted here it would read or write again
	// through the ordinary routes, as often as the app liked.
	if grantKind(g) == capabilityKindFilesPick {
		return nil, errors.New("a pick grant is used only on /v1/pick")
	}
	// A files.ai grant makes the app the holder's assistant over their AI
	// scope, acting for the holder who minted it: every assistant gate
	// (canRead on the holder's tenant, nodeInAIScope) applies unchanged, and
	// the holder is taken from the grant, never from a header.
	if grantKind(g) == capabilityKindFilesAI {
		return &Principal{Sub: g.CreatedBy, Via: viaAssistant, Grant: g, Env: env, AIGrant: true}, nil
	}
	// A files.links grant acts for its minter too, but only over the shares
	// it opens for them (IsLinksAssistant).
	if grantKind(g) == capabilityKindFilesLinks {
		return &Principal{Sub: g.CreatedBy, Via: viaLinks, Grant: g, Env: env}, nil
	}
	return &Principal{Sub: g.Subject, Via: viaAppGrant, Grant: g, Env: env}, nil
}

// verifyAppGrantToken is everything verifyAppGrant checks about the token,
// the grant row and the attested caller, whatever the kind of grant.
func (s *Server) verifyAppGrantToken(r *http.Request, tok string) (*grants.Grant, *grants.Envelope, error) {
	ctx := r.Context()
	env, err := grants.ParseToken(tok)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	if env.Exp > 0 && now.Unix() > env.Exp {
		return nil, nil, errors.New("token expired")
	}
	if env.Aud != appGrantAudience {
		return nil, nil, fmt.Errorf("audience %q != %q", env.Aud, appGrantAudience)
	}
	if env.JTI == "" {
		return nil, nil, errors.New("token has no jti")
	}
	g, err := s.Grants.Get(ctx, env.JTI)
	if err != nil {
		return nil, nil, errors.New("grant not found")
	}
	if !g.IsActive(now) {
		return nil, nil, errGrantInactive
	}
	if !strings.HasPrefix(g.Subject, grants.SubjectApp) {
		return nil, nil, errors.New("grant is not an app grant")
	}
	if g.TenantID != env.Sub || g.NodeID != env.Node {
		return nil, nil, errors.New("token does not match the grant")
	}
	bound, err := decodePubkey(g.BindingPubkey)
	if err != nil || len(bound) == 0 {
		return nil, nil, errors.New("grant has no binding key")
	}
	presented, err := decodePubkey(env.PK)
	if err != nil || !bytes.Equal(bound, presented) {
		return nil, nil, errors.New("signing key does not match the grant binding")
	}
	if !peerVerified(r) {
		return nil, nil, errAppNotAttested
	}
	want := grants.NormaliseAppSubject(g.Subject)
	appID := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(r.Header.Get(peerAppIDHeader))), "-", "")
	digest := strings.ToLower(strings.TrimSpace(r.Header.Get(peerImageDigestHeader)))
	if want == "" || (want != appID && want != digest) {
		return nil, nil, errors.New("attested caller is not the app this grant was approved for")
	}
	return g, env, nil
}

// errGrantInactive refuses a grant that was revoked, used up or has expired.
var errGrantInactive = errors.New("grant revoked or expired")

// errAppNotAttested refuses an app credential that did not arrive from an
// attested caller.
var errAppNotAttested = errors.New("an app credential is accepted only from an attested caller (mutual RA-TLS, listed in this app's allowed callers)")

// peerVerified reports whether enclave-os verified the caller's TEE-bound
// client certificate against this app's allowed callers.
func peerVerified(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get(peerVerifiedHeader)), "true")
}

// verifyAttestedAssistant authenticates an assistant enclave acting for a
// user (§8.7 RAG-in-enclave) from its ATTESTED IDENTITY, which is why no
// per-tool credential or shared secret has to exist. The principal it
// returns may run only the read-only, AI-scoped RAG surface (see
// IsAssistant).
//
// The caller presented a TEE-bound client certificate on an inbound mutual
// RA-TLS connection; enclave-os verified it (quote signature, measurements,
// the app's allowed-callers pin and the session channel binder) and
// republished the result as X-Privasys-Peer-*. Those headers are trustworthy
// here because enclave-os strips the entire namespace from every request that
// did not pass that verification, so a client cannot forge them.
//
// This function adds the app-layer half: the verified peer must be the
// workload this Drive instance was configured to accept, matched against
// AssistantEnclaveMeasurement (its app id, OID 3.6, or its code hash, OID
// 3.2 — the two forms that identify a workload rather than its host). The
// acting user is still named by X-Privasys-On-Behalf-Of, and the principal
// returned is the read-only, AI-scoped one.
//
// Empty configuration disables the path, and an unverified caller is refused:
// both directions fail closed.
func (s *Server) verifyAttestedAssistant(r *http.Request) (*Principal, error) {
	cfg := s.CurrentConfig()
	if cfg == nil || cfg.AssistantEnclaveMeasurement == "" {
		return nil, errors.New("attested assistant path not enabled")
	}
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get(peerVerifiedHeader)), "true") {
		return nil, errors.New("caller is not an attested peer")
	}
	appID := strings.ToLower(strings.TrimSpace(r.Header.Get(peerAppIDHeader)))
	digest := strings.ToLower(strings.TrimSpace(r.Header.Get(peerImageDigestHeader)))
	if !assistantMeasurementAllowed(cfg.AssistantEnclaveMeasurement, appID, digest) {
		return nil, errors.New("attested caller is not the configured assistant enclave")
	}
	sub := assistantActingSubject(r)
	if sub == "" && !isAssistantCatalogueRequest(r) {
		return nil, errors.New("missing acting subject (spend token or on-behalf-of)")
	}
	logNamedByHeader(r, appID)
	return &Principal{Sub: sub, Via: viaAssistant}, nil
}

// logNamedByHeader records that an accepted assistant named the person it acts
// for with the transitional on-behalf-of header, so its removal can wait until
// nobody relies on it. It logs the route's pattern (a tool's name is the
// caller's text), the app the runtime verified, whether a spend token named a
// payer too and whether the two agree. It never logs either subject.
func logNamedByHeader(r *http.Request, appID string) {
	named := strings.TrimSpace(r.Header.Get(onBehalfOfHeader))
	if named == "" {
		return
	}
	app := strings.TrimPrefix(grants.NormaliseAppSubject(grants.SubjectApp+appID), grants.SubjectApp)
	if app == "" {
		app = "unnamed"
	}
	route := r.Pattern
	if route == "" {
		route = "unknown"
	}
	payer := strings.TrimSpace(r.Header.Get(payerHeader))
	if payer == "" {
		log.Printf("assistant: on-behalf-of header, app=%s route=%q spend_token=no", app, route)
		return
	}
	match := "no"
	if payer == named {
		match = "yes"
	}
	log.Printf("assistant: on-behalf-of header, app=%s route=%q spend_token=yes match=%s", app, route, match)
}

// assistantActingSubject names the user an assistant enclave acts for: the
// runtime-asserted PAYER of a spend token (spend.go) when the caller sent
// one, else the transitional on-behalf-of header. The two agree on a
// caller running both; the second is deleted once no caller sends it.
func assistantActingSubject(r *http.Request) string {
	if sub := strings.TrimSpace(r.Header.Get(payerHeader)); sub != "" {
		return sub
	}
	return strings.TrimSpace(r.Header.Get(onBehalfOfHeader))
}

// assistantMeasurementAllowed reports whether the verified peer (its app id,
// OID 3.6, or its code hash, OID 3.2) matches the configured assistant set.
// The config value is a comma-separated list — one Drive instance can accept
// several assistant enclaves (confidential-ai for chat RAG, the Privasys
// Harness for agent sessions) without a schema change; a single value keeps
// its historical meaning. Empty entries are skipped; an empty config
// disables the path (the caller checks that first via the enabled gate).
func assistantMeasurementAllowed(configured, appID, digest string) bool {
	appID = strings.ToLower(strings.TrimSpace(appID))
	digest = strings.ToLower(strings.TrimSpace(digest))
	for _, want := range strings.FieldsFunc(configured, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n'
	}) {
		want = strings.ToLower(want)
		if (appID != "" && want == appID) || (digest != "" && want == digest) {
			return true
		}
	}
	return false
}

// isAssistantCatalogueRequest reports whether r is the static MCP tool
// catalogue fetch (GET /api/v1/mcp/tools). The assistant enclave pulls the
// catalogue on a cache-refresh timer, OUTSIDE any user request, so there is
// no acting user to name — and the catalogue is a fixed list that reveals
// nothing per-user. It is the only assistant request served without an
// on-behalf-of subject; every tool call and the settings surface still
// require one (the empty-sub principal fails canRead/PersonalTenantOf and
// the explicit guards on those handlers).
func isAssistantCatalogueRequest(r *http.Request) bool {
	return r.Method == http.MethodGet && r.URL.Path == "/api/v1/mcp/tools"
}

// decodePubkey accepts raw-std or std base64 (wallets vary).
func decodePubkey(s string) ([]byte, error) {
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

// --- handlers ---------------------------------------------------------

type createTenantRequest struct {
	Kind store.TenantKind `json:"kind"`
	Name string           `json:"name"`
}

func (s *Server) handleCreateTenant(w http.ResponseWriter, r *http.Request, p *Principal) {
	if !p.IsUser() {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if p.Guest {
		httpError(w, http.StatusForbidden, errGuestOwnsNothing)
		return
	}
	var req createTenantRequest
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.Kind == "" {
		req.Kind = store.TenantUser
	}
	t := &store.Tenant{Kind: req.Kind, Name: req.Name}
	if err := s.Store.CreateTenant(r.Context(), t, p.Sub); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, t)
}

type addMemberRequest struct {
	UserSub string           `json:"user_sub"`
	Role    store.MemberRole `json:"role"`
}

func (s *Server) handleAddMember(w http.ResponseWriter, r *http.Request, p *Principal) {
	tenantID := r.PathValue("tenantID")
	var req addMemberRequest
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !p.IsUser() || !s.canAdmin(r.Context(), tenantID, p.Sub) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := s.Store.AddMember(r.Context(), &store.Member{TenantID: tenantID, UserSub: req.UserSub, Role: req.Role}); err != nil {
		writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type createFolderRequest struct {
	ParentID string `json:"parent_id"`
	Name     string `json:"name"`
}

func (s *Server) handleCreateFolder(w http.ResponseWriter, r *http.Request, p *Principal) {
	tenantID := r.PathValue("tenantID")
	var req createFolderRequest
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	n, status, err := s.createFolder(r.Context(), p, tenantID, req.ParentID, req.Name)
	if err != nil {
		httpError(w, status, err)
		return
	}
	writeJSON(w, http.StatusCreated, nodeView(n))
}

func (s *Server) createFolder(ctx context.Context, p *Principal, tenantID, parentID, name string) (*store.Node, int, error) {
	if !s.allowNode(ctx, p, tenantID, parentID, grants.ScopeWrite) {
		return nil, http.StatusForbidden, errors.New("forbidden")
	}
	mek, err := s.tenantMEK(ctx, tenantID)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	hmacKey, err := crypto.DeriveNameHMACKey(mek, tenantID)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	n := &store.Node{
		TenantID: tenantID,
		Kind:     store.NodeFolder,
		Name:     name,
		NameHMAC: crypto.NameHMAC(hmacKey, name),
	}
	if parentID != "" {
		n.ParentID.String = parentID
		n.ParentID.Valid = true
	}
	if err := s.Store.CreateNode(ctx, n, p.Sub); err != nil {
		return nil, storeErrorStatus(err), err
	}
	return n, http.StatusCreated, nil
}

func (s *Server) handleListRoot(w http.ResponseWriter, r *http.Request, p *Principal) {
	tenantID := r.PathValue("tenantID")
	kids, status, err := s.listChildren(r.Context(), p, tenantID, "")
	if err != nil {
		httpError(w, status, err)
		return
	}
	writeJSON(w, http.StatusOK, s.mapNodesWithIndex(r.Context(), tenantID, kids))
}

func (s *Server) handleListFolder(w http.ResponseWriter, r *http.Request, p *Principal) {
	tenantID := r.PathValue("tenantID")
	folderID := r.PathValue("folderID")
	kids, status, err := s.listChildren(r.Context(), p, tenantID, folderID)
	if err != nil {
		httpError(w, status, err)
		return
	}
	writeJSON(w, http.StatusOK, s.mapNodesWithIndex(r.Context(), tenantID, kids))
}

// mapNodesWithIndex attaches each node's listing extras (one batched
// query): the semantic-index state for the searchable indicator
// ("excluded" for no_index nodes, folders included, so the toggle
// shows its real state) and the creator for the Owner column.
func (s *Server) mapNodesWithIndex(ctx context.Context, tenantID string, ns []*store.Node) []nodeJSON {
	out := mapNodes(ns)
	ids := make([]string, 0, len(ns))
	for _, n := range ns {
		ids = append(ids, n.ID)
	}
	meta, err := s.Store.ListNodeMeta(ctx, tenantID, ids)
	if err != nil {
		return out
	}
	for i := range out {
		m := meta[out[i].ID]
		out[i].IndexStatus = m.IndexStatus
		out[i].IndexChunksDone = m.ChunksDone
		out[i].IndexChunksTotal = m.ChunksTotal
		out[i].CreatedBy = m.CreatedBy
	}
	s.annotateWorkspaces(ctx, tenantID, out)
	s.annotateShared(ctx, tenantID, out)
	return out
}

// annotateShared marks the nodes in a listing that somebody else can
// currently reach. One query per listing, and a failure leaves the marks
// off rather than failing the listing: not knowing what is shared is a
// missing icon, while not listing the folder is a broken drive.
func (s *Server) annotateShared(ctx context.Context, tenantID string, out []nodeJSON) {
	if len(out) == 0 {
		return
	}
	ids := make([]string, 0, len(out))
	for i := range out {
		ids = append(ids, out[i].ID)
	}
	shared, err := s.Grants.SharedNodeIDs(ctx, tenantID, ids, time.Now().UTC())
	if err != nil {
		return
	}
	for i := range out {
		out[i].Shared = shared[out[i].ID]
	}
}

func (s *Server) listChildren(ctx context.Context, p *Principal, tenantID, folderID string) ([]*store.Node, int, error) {
	if !s.allowNode(ctx, p, tenantID, folderID, grants.ScopeRead) {
		return nil, http.StatusForbidden, errors.New("forbidden")
	}
	kids, err := s.Store.ListChildren(ctx, tenantID, folderID)
	if err != nil {
		return nil, storeErrorStatus(err), err
	}
	return kids, http.StatusOK, nil
}

// handleUploadFile expects the file body in the request body. The
// metadata (parent, name, mime) come from query parameters so the body
// stream is exactly the plaintext.
func (s *Server) handleUploadFile(w http.ResponseWriter, r *http.Request, p *Principal) {
	tenantID := r.PathValue("tenantID")
	q := r.URL.Query()
	name := q.Get("name")
	if name == "" {
		http.Error(w, "name query parameter required", http.StatusBadRequest)
		return
	}
	// overwrite=true rewrites a file of the same name in place instead of
	// colliding; the answer is 200 for a replacement, 201 for a new file.
	n, status, err := s.uploadFileInto(r.Context(), p, tenantID, q.Get("parent_id"), name, q.Get("mime"), r.Body, uploadOpts{
		noIndex:  q.Get("index") == "false",
		replace:  q.Get("overwrite") == "true",
		declared: r.ContentLength,
	})
	if err != nil {
		httpError(w, status, err)
		return
	}
	writeJSON(w, status, nodeView(n))
}

// uploadOpts carries the upload variations. declared is the plaintext
// size when it is known up front (Content-Length, or the staged size of
// a finished chunked session), else -1: replacing needs it, because the
// replacement is written over the existing blob and cannot be rolled
// back if it turns out to exceed the quota.
type uploadOpts struct {
	noIndex  bool
	replace  bool
	declared int64
}

// uploadFile stores an uploaded file under a free name, conflicting when
// the name is taken.
func (s *Server) uploadFile(ctx context.Context, p *Principal, tenantID, parentID, name, mime string, body io.Reader, noIndex bool) (*store.Node, int, error) {
	return s.uploadFileInto(ctx, p, tenantID, parentID, name, mime, body, uploadOpts{noIndex: noIndex, declared: -1})
}

// uploadFileInto stores an uploaded file. With opts.replace, a FILE of the
// same name in the destination is rewritten in place, keeping its node id
// and with it every share, link and index entry pointing at it; a FOLDER
// of that name still conflicts. Without it the name must be free.
func (s *Server) uploadFileInto(ctx context.Context, p *Principal, tenantID, parentID, name, mime string, body io.Reader, opts uploadOpts) (*store.Node, int, error) {
	if !s.allowNode(ctx, p, tenantID, parentID, grants.ScopeWrite) {
		return nil, http.StatusForbidden, errors.New("forbidden")
	}
	// Resolve what is being replaced before anything is written: its bytes
	// are about to be freed, so they count as quota headroom below.
	var existing *store.Node
	if opts.replace {
		prev, perr := s.Store.ChildByName(ctx, tenantID, parentID, name)
		switch {
		case perr != nil && !errors.Is(perr, store.ErrNotFound):
			return nil, storeErrorStatus(perr), perr
		case perr == nil && prev != nil && prev.Kind != store.NodeFile:
			return nil, http.StatusConflict, fmt.Errorf("a folder named %q already exists here", name)
		case perr == nil && prev != nil:
			if !s.allowNode(ctx, p, tenantID, prev.ID, grants.ScopeWrite) {
				return nil, http.StatusForbidden, errors.New("forbidden")
			}
			existing = prev
		}
	}
	// Quota: a 0 limit is unlimited. Fast-reject when already at/over the
	// ceiling; otherwise cap the upload so a streamed body cannot blow
	// past it, and make the precise check after the write.
	limit := s.quotaLimit()
	var free int64
	if limit > 0 {
		used, uerr := s.Store.TenantUsageBytes(ctx, tenantID)
		if uerr != nil {
			return nil, http.StatusInternalServerError, uerr
		}
		free = limit - used
		if existing != nil {
			free += existing.PlainSize // the bytes this write replaces
		}
		if free <= 0 {
			return nil, http.StatusRequestEntityTooLarge,
				fmt.Errorf("tenant storage quota reached (%d bytes)", limit)
		}
		if existing != nil {
			// A replacement overwrites the blob as it streams, so an
			// over-quota body cannot be undone after the fact: decide from
			// the declared size before a byte is written.
			if opts.declared < 0 {
				return nil, http.StatusLengthRequired, errors.New("replacing a file needs a known content length")
			}
			if opts.declared > free {
				return nil, http.StatusRequestEntityTooLarge,
					fmt.Errorf("replacement would exceed the tenant storage quota (%d bytes)", limit)
			}
		}
		body = io.LimitReader(body, free+1)
	}
	mek, err := s.tenantMEK(ctx, tenantID)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	dek, err := crypto.DeriveDEK(mek, tenantID)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	// A new file keeps its content under its own node id. A replacement
	// writes to an id of its own, so the content it supersedes stays
	// readable as history instead of being overwritten in place. The node
	// keeps its identity either way, and with it every share, link and
	// index row that points at the file.
	nodeID := store.NewID()
	targetID := nodeID
	if existing != nil {
		targetID = store.NewID()
	}
	bk, err := s.backendFor(ctx, tenantID)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	wr, err := manifest.Write(ctx, bk, dek, tenantID, targetID, mime, 0, body)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	root, err := hex.DecodeString(wr.Manifest.MerkleRoot)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	if existing != nil {
		prev := *existing
		newRev, uerr := s.Store.UpdateNodeContentCond(ctx, tenantID, existing.ID, wr.WrappedCEK, root,
			wr.ManifestKey, wr.Manifest.PlainSize, p.Sub, -1)
		if uerr != nil {
			// The row still points at the old content, so what was just
			// written is unreachable: reclaim it rather than leak it.
			_ = manifest.Delete(ctx, bk, dek, tenantID, targetID, wr.WrappedCEK)
			return nil, storeErrorStatus(uerr), uerr
		}
		existing.WrappedCEK, existing.ManifestRef = wr.WrappedCEK, wr.ManifestKey
		existing.MerkleRoot, existing.PlainSize = root, wr.Manifest.PlainSize
		existing.Rev = newRev
		s.recordContentVersion(ctx, bk, dek, tenantID, &prev, targetID, wr.ManifestKey,
			root, wr.WrappedCEK, wr.Manifest.PlainSize, newRev, p.Sub)
		if opts.noIndex {
			s.scheduleIndexing(ctx, existing, true)
		} else {
			s.scheduleIndexingChecked(ctx, existing)
		}
		return existing, http.StatusOK, nil
	}
	hmacKey, err := crypto.DeriveNameHMACKey(mek, tenantID)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	n := &store.Node{
		TenantID:    tenantID,
		Kind:        store.NodeFile,
		Name:        name,
		NameHMAC:    crypto.NameHMAC(hmacKey, name),
		MimeHint:    mime,
		ID:          nodeID,
		MerkleRoot:  root,
		WrappedCEK:  wr.WrappedCEK,
		ManifestRef: wr.ManifestKey,
		PlainSize:   wr.Manifest.PlainSize,
	}
	if parentID != "" {
		n.ParentID.String = parentID
		n.ParentID.Valid = true
	}
	// Precise quota check now that the true size is known: the capped
	// reader let at most free+1 bytes through, so a file exactly at the
	// ceiling passes and anything larger is rejected and cleaned up.
	if limit > 0 && n.PlainSize > free {
		_ = manifest.Delete(ctx, bk, dek, tenantID, n.ID, n.WrappedCEK)
		return nil, http.StatusRequestEntityTooLarge,
			fmt.Errorf("upload would exceed the tenant storage quota (%d bytes)", limit)
	}
	if err := s.Store.CreateNode(ctx, n, p.Sub); err != nil {
		return nil, storeErrorStatus(err), err
	}
	// Searchable by default: schedule semantic indexing unless the
	// upload opted out (folder exclusions re-check inside the worker).
	if opts.noIndex {
		s.scheduleIndexing(ctx, n, true)
	} else {
		s.scheduleIndexingChecked(ctx, n)
	}
	return n, http.StatusCreated, nil
}

// quotaLimit returns the per-tenant byte ceiling from the instance
// config (0 = unlimited). A per-tenant override can layer on later.
func (s *Server) quotaLimit() int64 {
	if cfg := s.CurrentConfig(); cfg != nil {
		return cfg.QuotaDefaultBytes
	}
	return 0
}

func (s *Server) handleDownloadFile(w http.ResponseWriter, r *http.Request, p *Principal) {
	tenantID := r.PathValue("tenantID")
	fileID := r.PathValue("fileID")

	// D4: a Range request decrypts only the covering chunks and answers 206.
	if rangeHdr := r.Header.Get("Range"); rangeHdr != "" {
		s.serveRange(w, r, p, tenantID, fileID, rangeHdr)
		return
	}

	n, rc, status, err := s.openFile(r.Context(), p, tenantID, fileID)
	if err != nil {
		httpError(w, status, err)
		return
	}
	defer rc.Close()
	setInertContentHeaders(w, n.Name)
	if n.MimeHint != "" {
		w.Header().Set("Content-Type", n.MimeHint)
	}
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("ETag", strconv.Quote(strconv.FormatInt(n.Rev, 10)))
	w.Header().Set("Content-Length", strconv.FormatInt(n.PlainSize, 10))
	w.Header().Set("X-Drive-Merkle-Root", hex.EncodeToString(n.MerkleRoot))
	start := time.Now()
	written, err := io.Copy(w, rc)
	// Access telemetry (§7.6): subject, node, bytes, stream span. The
	// front marks explicit downloads with ?ctx=download; everything
	// else counts as a view. Recorded best-effort after the stream.
	s.recordAccess(p, tenantID, fileID, r.URL.Query().Get("ctx"), written, time.Since(start))
	if err != nil {
		// Best-effort: response already started.
		return
	}
}

// recordAccess writes one access event for a user principal. Internal
// readers (the indexer) never come through here, and app principals
// are attributed by their grant subject.
func (s *Server) recordAccess(p *Principal, tenantID, nodeID, ctxKind string, bytes int64, d time.Duration) {
	if p == nil || p.Sub == "" {
		return
	}
	event := "view"
	switch {
	case ctxKind == "download":
		event = "download"
	case ctxKind == "search":
		// D8: bytes carries bytes_scanned — compute Drive did for the
		// caller — attributed to the grant subject or user.
		event = "search"
	case !p.IsUser():
		event = "tool"
	}
	s.bg.Add(1)
	go func() {
		defer s.bg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := s.Store.RecordAccessEvent(ctx, store.AccessEvent{
			TenantID: tenantID, Sub: p.Sub, Event: event, NodeID: nodeID,
			DurationMS: d.Milliseconds(), Bytes: bytes,
		}); err != nil {
			log.Printf("metrics: record access: %v", err)
		}
	}()
}

// handleTenantMetrics serves the owner's Insights aggregates: per-day
// series, top nodes, per-sub table. Subs are opaque — the wallet
// decorates them client-side; no PII lives here.
func (s *Server) handleTenantMetrics(w http.ResponseWriter, r *http.Request, p *Principal) {
	tenantID := r.PathValue("tenantID")
	if !p.IsUser() || !s.canShare(r.Context(), tenantID, p.Sub) {
		httpError(w, http.StatusForbidden, errors.New("forbidden"))
		return
	}
	days := 30
	if v, err := strconv.Atoi(r.URL.Query().Get("days")); err == nil && v > 0 && v <= 365 {
		days = v
	}
	series, err := s.Store.MetricsSeries(r.Context(), tenantID, days)
	if err != nil {
		httpError(w, http.StatusInternalServerError, err)
		return
	}
	topNodes, err := s.Store.MetricsTopNodes(r.Context(), tenantID, days, 20)
	if err != nil {
		httpError(w, http.StatusInternalServerError, err)
		return
	}
	subs, err := s.Store.MetricsSubs(r.Context(), tenantID, days, 100)
	if err != nil {
		httpError(w, http.StatusInternalServerError, err)
		return
	}
	uniq, err := s.Store.MetricsUniqueSubs(r.Context(), tenantID, days)
	if err != nil {
		httpError(w, http.StatusInternalServerError, err)
		return
	}
	if series == nil {
		series = []store.MetricsDay{}
	}
	rd, err := s.newNodeReader(r.Context(), p, tenantID)
	if err != nil {
		httpError(w, http.StatusInternalServerError, err)
		return
	}
	keptTop := []store.MetricsNode{}
	for _, n := range topNodes {
		if rd.readableLive(n.NodeID) {
			keptTop = append(keptTop, n)
		}
	}
	topNodes = keptTop
	if subs == nil {
		subs = []store.MetricsSub{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"days": days, "series": series, "top_nodes": topNodes, "subs": subs,
		"unique_subs": uniq,
	})
}

func (s *Server) openFile(ctx context.Context, p *Principal, tenantID, fileID string) (*store.Node, io.ReadCloser, int, error) {
	n, bk, dek, status, err := s.fileReadCtx(ctx, p, tenantID, fileID)
	if err != nil {
		return nil, nil, status, err
	}
	_, rc, err := manifest.Read(ctx, bk, dek, tenantID, contentObjectID(n), n.WrappedCEK)
	if err != nil {
		return nil, nil, http.StatusInternalServerError, err
	}
	return n, rc, http.StatusOK, nil
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request, p *Principal) {
	tenantID := r.PathValue("tenantID")
	nodeID := r.PathValue("nodeID")
	status, err := s.deleteNode(r.Context(), p, tenantID, nodeID)
	if err != nil {
		httpError(w, status, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deleteNode(ctx context.Context, p *Principal, tenantID, nodeID string) (int, error) {
	// Users delete with their write permission; apps need an explicit
	// delete scope on the grant.
	need := grants.ScopeWrite
	if !p.IsUser() {
		need = grants.ScopeDelete
	}
	// A folder goes with its whole subtree: a restricted folder inside it
	// must admit the caller too.
	if !s.allowNode(ctx, p, tenantID, nodeID, need) || s.subtreeHidesFrom(ctx, p, tenantID, nodeID) {
		return http.StatusForbidden, errors.New("forbidden")
	}
	n, err := s.Store.GetNode(ctx, tenantID, nodeID)
	if err != nil {
		return storeErrorStatus(err), err
	}
	// Reclaim the sealed blob of every file in the subtree. Deleting a folder
	// (a conversation, a UI folder) otherwise removes the rows but leaves the
	// descendants' object-store bytes orphaned forever.
	files := []*store.Node{n}
	if n.Kind == store.NodeFolder {
		if files, err = s.Store.ListSubtreeFiles(ctx, tenantID, nodeID); err != nil {
			return http.StatusInternalServerError, err
		}
	}
	s.deleteFileBlobs(ctx, tenantID, files)
	if err := s.Store.DeleteNode(ctx, tenantID, nodeID, p.Sub); err != nil {
		return storeErrorStatus(err), err
	}
	return http.StatusNoContent, nil
}

// deleteFileBlobs reclaims the sealed object-store bytes of the given file
// nodes. Best-effort: a failed unlink leaves a harmless orphan rather than
// blocking the delete. The tenant DEK is derived once for the whole batch.
func (s *Server) deleteFileBlobs(ctx context.Context, tenantID string, files []*store.Node) {
	has := false
	for _, n := range files {
		if n != nil && n.Kind == store.NodeFile && n.WrappedCEK != nil {
			has = true
			break
		}
	}
	if !has {
		return
	}
	mek, err := s.tenantMEK(ctx, tenantID)
	if err != nil {
		return
	}
	dek, err := crypto.DeriveDEK(mek, tenantID)
	if err != nil {
		return
	}
	bk, err := s.backendFor(ctx, tenantID)
	if err != nil {
		return
	}
	for _, n := range files {
		if n == nil || n.Kind != store.NodeFile || n.WrappedCEK == nil {
			continue
		}
		// Every retained revision is addressed by an id of its own, so the
		// node's current blob alone would leave history behind.
		live := contentObjectID(n)
		s.deleteVersionBlobs(ctx, bk, dek, tenantID, n.ID, live)
		_ = manifest.Delete(ctx, bk, dek, tenantID, live, n.WrappedCEK)
	}
}

type createGrantRequest struct {
	Subject       string         `json:"subject"`
	Scope         []grants.Scope `json:"scope"`
	BindingPubkey string         `json:"binding_pubkey,omitempty"`
	ExpiresUnix   int64          `json:"expires_unix,omitempty"`
	Meta          string         `json:"meta,omitempty"`
}

func (s *Server) handleCreateGrant(w http.ResponseWriter, r *http.Request, p *Principal) {
	tenantID := r.PathValue("tenantID")
	nodeID := r.PathValue("nodeID")
	// A folder ACL override governs sharing too: a member the override
	// excludes may not mint a grant on the node.
	if !p.IsUser() || !s.canShare(r.Context(), tenantID, p.Sub) ||
		!s.aclAllows(r.Context(), tenantID, nodeID, p.Sub) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var req createGrantRequest
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.Subject == "" {
		http.Error(w, "subject required", http.StatusBadRequest)
		return
	}
	if strings.HasPrefix(req.Subject, grants.SubjectApp) {
		if req.BindingPubkey == "" {
			http.Error(w, "app grants require binding_pubkey", http.StatusBadRequest)
			return
		}
		// The subject names the approved workload and is matched against
		// the attested peer identity on the data plane, so it must be a form
		// enclave-os republishes: the app id (OID 3.6) by preference, or a
		// code hash (OID 3.2). Normalised here so that match is exact.
		id := grants.NormaliseAppSubject(req.Subject)
		if id == "" {
			http.Error(w, "app grant subject must be app:<app id hex> (a 64-hex code hash is also accepted)", http.StatusBadRequest)
			return
		}
		req.Subject = grants.SubjectApp + id
	}
	g := &grants.Grant{
		TenantID:      tenantID,
		NodeID:        nodeID,
		Subject:       req.Subject,
		Scope:         req.Scope,
		CreatedBy:     p.Sub,
		BindingPubkey: req.BindingPubkey,
		Meta:          req.Meta,
	}
	if req.ExpiresUnix > 0 {
		t := time.Unix(req.ExpiresUnix, 0).UTC()
		g.ExpiresAt = &t
	}
	if err := s.Grants.Create(r.Context(), g); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusCreated, g)
}

func (s *Server) handleRevokeGrant(w http.ResponseWriter, r *http.Request, p *Principal) {
	tenantID := r.PathValue("tenantID")
	grantID := r.PathValue("grantID")
	if !p.IsUser() || !s.canShare(r.Context(), tenantID, p.Sub) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if g, err := s.Grants.Get(r.Context(), grantID); err == nil && g.TenantID == tenantID &&
		!s.aclAllows(r.Context(), tenantID, g.NodeID, p.Sub) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := s.Grants.Revoke(r.Context(), tenantID, grantID); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.withdrawLinkFunding(r, p, tenantID, grantID)
	w.WriteHeader(http.StatusNoContent)
}

// withdrawLinkFunding withdraws, as Drive, the billing grant of a link that
// was just revoked, so the sharer's payment authorisation ends with the link.
// A failure stays held and the sweep tries again (sweepLinkBilling).
func (s *Server) withdrawLinkFunding(r *http.Request, _ *Principal, tenantID, grantID string) {
	g, err := s.Grants.Get(r.Context(), grantID)
	if err != nil || g.TenantID != tenantID || g.Subject != grants.SubjectLink {
		return
	}
	meta, err := parseLinkMeta(g.Meta)
	if err != nil {
		return
	}
	for _, id := range append([]string{meta.BillingGrant}, meta.PriorGrants...) {
		if id == "" {
			continue
		}
		s.holdFunding(r.Context(), tenantID, grantID, id)
		if err := s.withdrawHeld(r.Context(), id); err != nil {
			log.Printf("links: withdrawing the funding of link %.8s: %v (the sweep retries)", grantID, err)
		}
	}
}

func (s *Server) handleChanges(w http.ResponseWriter, r *http.Request, p *Principal) {
	tenantID := r.PathValue("tenantID")
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rows, status, err := s.listChanges(r.Context(), p, tenantID, since, limit)
	if err != nil {
		httpError(w, status, err)
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) listChanges(ctx context.Context, p *Principal, tenantID string, since int64, limit int) ([]store.ChangeRow, int, error) {
	if !p.IsUser() || !s.canRead(ctx, tenantID, p.Sub) {
		return nil, http.StatusForbidden, errors.New("forbidden")
	}
	rows, err := s.Store.ListChanges(ctx, tenantID, since, limit)
	if err != nil {
		return nil, storeErrorStatus(err), err
	}
	rd, err := s.newNodeReader(ctx, p, tenantID)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	kept := rows[:0]
	for _, c := range rows {
		if rd.changeVisible(c) {
			kept = append(kept, c)
		}
	}
	return kept, http.StatusOK, nil
}

func (s *Server) handleQuota(w http.ResponseWriter, r *http.Request, p *Principal) {
	tenantID := r.PathValue("tenantID")
	if !p.IsUser() || !s.canRead(r.Context(), tenantID, p.Sub) {
		httpError(w, http.StatusForbidden, errors.New("forbidden"))
		return
	}
	used, err := s.Store.TenantUsageBytes(r.Context(), tenantID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	limit := s.quotaLimit()
	out := map[string]any{"used_bytes": used, "limit_bytes": limit, "unlimited": limit == 0}
	if top, apps := s.quotaBreakdown(r.Context(), tenantID); top != nil {
		// A folder the caller may not open shows no size.
		top = s.readableUsage(r.Context(), p, tenantID, top)
		apps = s.readableUsage(r.Context(), p, tenantID, apps)
		out["breakdown"] = top
		if apps != nil {
			out["apps"] = apps
		}
	}
	if limit > 0 {
		out["remaining_bytes"] = max64(0, limit-used)
	}
	writeJSON(w, http.StatusOK, out)
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

type exportRequest struct {
	Mode export.Mode `json:"mode"`
	// Obsidian rewrites markdown drive:// citations to relative links so
	// the export opens as an Obsidian vault, graph included (§8.7).
	Obsidian bool `json:"obsidian"`
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request, p *Principal) {
	tenantID := r.PathValue("tenantID")
	if !p.IsUser() || !s.canRead(r.Context(), tenantID, p.Sub) ||
		s.subtreeHidesFrom(r.Context(), p, tenantID, "") {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var req exportRequest
	if r.ContentLength > 0 {
		if err := readJSON(r, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	if req.Mode == "" {
		req.Mode = export.ModePlaintext
	}
	mek, err := s.tenantMEK(r.Context(), tenantID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	dek, err := crypto.DeriveDEK(mek, tenantID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	bk, err := s.backendFor(r.Context(), tenantID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="drive-export.zip"`)
	if _, err := export.WriteZip(r.Context(), s.Store, bk, dek, tenantID, req.Mode, req.Obsidian, w); err != nil {
		// Headers already sent — best effort.
		return
	}
}

// --- access control ---------------------------------------------------

// memberRole returns the caller's role in the tenant, or "" when not a
// member. User tenants have exactly one member: the owner, recorded at
// tenant creation.
func (s *Server) memberRole(ctx context.Context, tenantID, sub string) store.MemberRole {
	r, err := s.Store.MemberRoleOf(ctx, tenantID, sub)
	if err != nil {
		return ""
	}
	return r
}

// tenantKind returns the tenant's kind, or "" on error.
func (s *Server) tenantKind(ctx context.Context, tenantID string) store.TenantKind {
	t, err := s.Store.GetTenant(ctx, tenantID)
	if err != nil {
		return ""
	}
	return t.Kind
}

func (s *Server) canRead(ctx context.Context, tenantID, sub string) bool {
	return s.memberRole(ctx, tenantID, sub) != ""
}

func (s *Server) canWrite(ctx context.Context, tenantID, sub string) bool {
	r := s.memberRole(ctx, tenantID, sub)
	return r != "" && r != store.RoleReader
}

func (s *Server) canShare(ctx context.Context, tenantID, sub string) bool {
	return s.canWrite(ctx, tenantID, sub)
}

func (s *Server) canAdmin(ctx context.Context, tenantID, sub string) bool {
	r := s.memberRole(ctx, tenantID, sub)
	return r == store.RoleOwner || r == store.RoleAdmin
}

// allowNode is the per-node access check for both principal kinds.
// nodeID may be "" for root-level operations (list root, create at
// root); app principals are always confined to their granted node's
// subtree, so a root-level operation is never allowed on a grant.
func (s *Server) allowNode(ctx context.Context, p *Principal, tenantID, nodeID string, need grants.Scope) bool {
	if p.IsLinksAssistant() {
		return need == grants.ScopeRead && s.assistantMayReadShared(ctx, p.Sub, tenantID, nodeID)
	}
	if p.IsAssistant() {
		// The assistant enclave may only READ, and only inside the tenant's
		// AI-scoped node set (§8.7 RAG-in-enclave), or inside a share the
		// user opened through it (assistantshares.go).
		if need != grants.ScopeRead {
			return false
		}
		return (s.canRead(ctx, tenantID, p.Sub) && s.aclAllows(ctx, tenantID, nodeID, p.Sub) &&
			s.nodeInAIScope(ctx, tenantID, nodeID)) ||
			s.assistantMayReadShared(ctx, p.Sub, tenantID, nodeID)
	}
	if p.IsUser() {
		if need == grants.ScopeRead {
			if s.canRead(ctx, tenantID, p.Sub) && s.aclAllows(ctx, tenantID, nodeID, p.Sub) {
				return true
			}
			// A user-to-user share grants the recipient read access to the
			// shared node (or its subtree), independent of tenant
			// membership and folder ACLs — the owner's explicit share is
			// the authorisation.
			return s.hasReadShare(ctx, tenantID, nodeID, p.Sub)
		}
		return s.canWrite(ctx, tenantID, p.Sub) && s.aclAllows(ctx, tenantID, nodeID, p.Sub)
	}
	// A link reader only ever reads; the subtree check below confines it.
	if p.Link && need != grants.ScopeRead {
		return false
	}
	// App principal (or link reader): exact tenant, granted scope, node
	// inside the granted subtree.
	if p.Grant == nil || p.Grant.TenantID != tenantID {
		return false
	}
	if !p.Grant.HasScope(need) && !(need == grants.ScopeWrite && p.Grant.HasScope("read-write")) {
		return false
	}
	if nodeID == "" {
		return false
	}
	ok, err := s.Store.IsDescendantOrSelf(ctx, tenantID, p.Grant.NodeID, nodeID)
	return err == nil && ok && s.grantHonoured(ctx, p.Grant, nodeID)
}

// aclAllows applies enterprise folder ACL overrides: if the nearest
// ancestor of nodeID (or nodeID itself) carries an override, the
// caller's role must be in its permitted set. The tenant owner is
// always allowed (an override cannot lock the owner out). User tenants
// and paths with no override inherit the tenant ACL unchanged (allow).
func (s *Server) aclAllows(ctx context.Context, tenantID, nodeID, sub string) bool {
	if nodeID == "" || s.tenantKind(ctx, tenantID) != store.TenantEnterprise {
		return true
	}
	roles, err := s.Store.EffectiveACL(ctx, tenantID, nodeID)
	if err != nil {
		return false
	}
	if roles == nil {
		return true // no override in the path
	}
	role := s.memberRole(ctx, tenantID, sub)
	if role == store.RoleOwner {
		return true
	}
	for _, r := range roles {
		if store.MemberRole(r) == role {
			return true
		}
	}
	return false
}

// handleSetNodeACL sets or clears a folder's ACL override (owner/admin).
// Body: {"roles": ["owner","admin","contributor"]}; an empty/absent
// roles list clears the override (inherit the tenant ACL).
func (s *Server) handleSetNodeACL(w http.ResponseWriter, r *http.Request, p *Principal) {
	tenantID := r.PathValue("tenantID")
	nodeID := r.PathValue("nodeID")
	if !p.IsUser() || !s.canAdmin(r.Context(), tenantID, p.Sub) {
		httpError(w, http.StatusForbidden, errors.New("owner/admin only"))
		return
	}
	var req struct {
		Roles []string `json:"roles"`
	}
	if err := readJSON(r, &req); err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	for _, role := range req.Roles {
		switch store.MemberRole(role) {
		case store.RoleOwner, store.RoleAdmin, store.RoleContributor, store.RoleReader:
		default:
			httpError(w, http.StatusBadRequest, fmt.Errorf("unknown role %q", role))
			return
		}
	}
	if err := s.Store.SetNodeACL(r.Context(), tenantID, nodeID, req.Roles); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"node_id": nodeID, "roles": req.Roles})
}

// --- helpers ----------------------------------------------------------

type nodeJSON struct {
	ID          string `json:"id"`
	TenantID    string `json:"tenant_id"`
	ParentID    string `json:"parent_id,omitempty"`
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	MimeHint    string `json:"mime_hint,omitempty"`
	PlainSize   int64  `json:"size_bytes"`
	MerkleRoot  string `json:"merkle_root_hex,omitempty"`
	ManifestRef string `json:"manifest_ref,omitempty"`
	// IndexStatus: '' | pending | processing | indexed | skipped |
	// failed | excluded — drives the searchable indicator in listings.
	IndexStatus string `json:"index_status,omitempty"`
	// IndexChunksDone/Total drive the progress bar while IndexStatus is
	// "processing": `done` of `total` chunks embedded (0/0 until known).
	IndexChunksDone  int `json:"index_chunks_done,omitempty"`
	IndexChunksTotal int `json:"index_chunks_total,omitempty"`
	// CreatedBy is the creator's sub (the Owner column); UpdatedAt is
	// RFC3339 (the Modified column).
	CreatedBy string `json:"created_by,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
	// Rev is the node's revision token (D1): the value to send back as
	// If-Match on a conditional write, and a directory's version. Always
	// present (0 is a valid rev for a freshly created node).
	// WorkspaceManifestID is set on a folder that holds a workspace snapshot
	// (`.workspace.json` beside `.blobs/`): the front renders it as one item
	// and reads the manifest by this id. See workspace.go.
	WorkspaceManifestID string `json:"workspace_manifest_id,omitempty"`
	// Shared reports that somebody else can currently reach this node: an
	// active grant of any kind sits on it (a link, a named recipient, an
	// app). It is what a listing marks so an owner can see which of their
	// folders have left the drive without opening each one's sharing panel.
	// Grants on an ANCESTOR are not counted: the mark says "this is the
	// thing that was shared", which is the question the icon answers.
	Shared bool  `json:"shared,omitempty"`
	Rev    int64 `json:"rev"`
}

func nodeView(n *store.Node) nodeJSON {
	v := nodeJSON{
		ID: n.ID, TenantID: n.TenantID, Kind: string(n.Kind),
		Name: n.Name, MimeHint: n.MimeHint, PlainSize: n.PlainSize,
		ManifestRef: n.ManifestRef, Rev: n.Rev,
	}
	if !n.UpdatedAt.IsZero() {
		v.UpdatedAt = n.UpdatedAt.UTC().Format(time.RFC3339)
	}
	if n.ParentID.Valid {
		v.ParentID = n.ParentID.String
	}
	if len(n.MerkleRoot) > 0 {
		v.MerkleRoot = hex.EncodeToString(n.MerkleRoot)
	}
	return v
}

func mapNodes(ns []*store.Node) []nodeJSON {
	out := make([]nodeJSON, 0, len(ns))
	for _, n := range ns {
		out = append(out, nodeView(n))
	}
	return out
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func readJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return errors.New("empty request body")
	}
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	return json.Unmarshal(body, dst)
}

func httpError(w http.ResponseWriter, status int, err error) {
	// A stale/unavailable vault MEK is recoverable by re-arming; emit a
	// machine-readable 409 so a client re-arms and retries rather than
	// treating it as a hard failure, regardless of the status the caller
	// mapped it to.
	if errors.Is(err, ErrVaultKeyStale) {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": err.Error(), "code": "vault_key_stale",
		})
		return
	}
	http.Error(w, err.Error(), status)
}

func storeErrorStatus(err error) int {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, store.ErrConflict):
		return http.StatusConflict
	case errors.Is(err, store.ErrInvalidInput):
		return http.StatusBadRequest
	case errors.Is(err, store.ErrForbidden):
		return http.StatusForbidden
	default:
		return http.StatusInternalServerError
	}
}

func writeStoreError(w http.ResponseWriter, err error) {
	httpError(w, storeErrorStatus(err), err)
}

// statusRecorder captures the response status for the request log.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		start := time.Now()
		next.ServeHTTP(rec, r)
		// The host asks these every few seconds. Logged only when they fail,
		// so they do not push everything else out of the captured log.
		if rec.status == http.StatusOK && (r.URL.Path == "/health" || r.URL.Path == "/readiness") {
			return
		}
		log.Printf("%s %s -> %d (%s)", r.Method, r.URL.Path, rec.status, time.Since(start).Round(time.Millisecond))
	})
}
