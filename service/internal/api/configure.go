package api

import (
	"errors"
	"net/http"

	"github.com/Privasys/drive/service/internal/config"
)

// handleHealth is process liveness: 200 whenever the service is up. The
// manager's container health check probes this, so it must not signal
// configuration state (that is what /readiness is for).
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

// handleReadiness is the manifest's readiness_path: 503 until the
// instance is configured, 200 after.
func (s *Server) handleReadiness(w http.ResponseWriter, r *http.Request) {
	if s.CurrentConfig() == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "awaiting_config"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ready"})
}

// appStatusDoc is the tolerant status document the platform reconciler
// parses from status_path (state/activity/message/progress).
type appStatusDoc struct {
	State    string `json:"state"`
	Activity string `json:"activity,omitempty"`
	Message  string `json:"message,omitempty"`
	Mode     string `json:"mode,omitempty"`
	Version  string `json:"version,omitempty"`
	// AI discloses the fleet dependency the instance uses for its index
	// (§8.6): models, whether the dial is measurement-pinned, and whether
	// plaintext leaves at ingestion for summaries.
	AI *aiStatusDoc `json:"ai,omitempty"`
}

// aiStatusDoc is the public disclosure of the instance's AI dependency.
type aiStatusDoc struct {
	Endpoint          string `json:"endpoint,omitempty"`
	EmbeddingsModel   string `json:"embeddings_model,omitempty"`
	RerankModel       string `json:"rerank_model,omitempty"`
	ChatModel         string `json:"chat_model,omitempty"`
	SummariseOnIngest bool   `json:"summarise_on_ingest"`
	// Pinned is true when every fleet call verifies the peer's attested
	// identity against the configured dependency set (fail closed).
	Pinned bool `json:"pinned"`
}

func (s *Server) statusDoc() appStatusDoc {
	doc := appStatusDoc{Version: s.Version}
	if cfg := s.CurrentConfig(); cfg != nil {
		doc.State = "ready"
		doc.Activity = "serving"
		doc.Mode = string(cfg.Mode)
		doc.Message = "Drive is configured (" + string(cfg.Mode) + " mode) and serving."
		if cfg.EmbeddingsBaseURL != "" {
			doc.AI = &aiStatusDoc{
				Endpoint: cfg.EmbeddingsBaseURL, EmbeddingsModel: cfg.EmbeddingsModel,
				RerankModel: cfg.RerankModel, ChatModel: cfg.ChatModel,
				SummariseOnIngest: cfg.SummariseOnIngest && cfg.ChatModel != "",
				Pinned:            cfg.EmbeddingsDependency != "",
			}
		}
	} else {
		doc.State = "awaiting_config"
		doc.Activity = "awaiting configuration"
		doc.Message = "Waiting for the owner to set the operating mode via the configure tool."
	}
	return doc
}

// handleStatus is the manifest's status_path (unauthenticated GET — it
// exposes no tenant data, only readiness).
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.statusDoc())
}

// handleStatusTool is the role:status manifest tool (authenticated POST).
func (s *Server) handleStatusTool(w http.ResponseWriter, r *http.Request, _ *Principal) {
	writeJSON(w, http.StatusOK, s.statusDoc())
}

// configureRequest uses pointer fields so an omitted field keeps its
// current value (merge-by-omission): a re-configure that only touches
// the embeddings settings must never wipe the escrow reference or the
// recovery policy, which the portal form does not carry. Send an empty
// string to clear a field explicitly.
type configureRequest struct {
	Mode              config.Mode `json:"mode"`
	QuotaDefaultBytes *int64      `json:"quota_default_bytes"`
	// MgmtBaseURL enables self-healing of stale vault attestation
	// tokens via the control plane (see config.Config).
	MgmtBaseURL *string `json:"mgmt_base_url"`
	// OIDCClientID binds the billing grants that fund attribute-gated
	// shares to the front end's OAuth client (see config.Config).
	OIDCClientID *string `json:"oidc_client_id"`
	// UIOrigin is the address pages redirect to (see config.Config).
	UIOrigin *string `json:"ui_origin"`
	// AppMessages is accepted and ignored: share requests and decisions
	// always go to the wallet as app forms and app messages now.
	AppMessages *bool `json:"app_messages"`
	// The user-bearer audience list, its log-only switch, and the web
	// front's audience (see config.Config).
	OIDCAudience         *string `json:"oidc_audience"`
	OIDCAudienceLogOnly  *bool   `json:"oidc_audience_log_only"`
	AcceptApprovalTokens *bool   `json:"accept_approval_tokens"`
	UIAudience           *string `json:"ui_audience"`
	UIClientID           *string `json:"ui_client_id"`
	// OwnSubjects: see config.Config.
	OwnSubjects *bool `json:"own_subjects"`
	// Semantic-index embedding backend (see config.Config). The
	// dependency pin makes every embeddings call verify the fleet's
	// attested identity before sending data.
	EmbeddingsBaseURL    *string `json:"embeddings_base_url"`
	EmbeddingsModel      *string `json:"embeddings_model"`
	EmbeddingsAPIKey     *string `json:"embeddings_api_key"`
	EmbeddingsDependency *string `json:"embeddings_dependency"`
	EmbeddingsAllowDebug *bool   `json:"embeddings_allow_debug"`
	ChatModel            *string `json:"chat_model"`
	RerankModel          *string `json:"rerank_model"`
	SummariseOnIngest    *bool   `json:"summarise_on_ingest"`
	// Instance object backend (see config.Config): the store for encrypted
	// chunk bodies. object_credential is secret (GCS SA JSON or an
	// s3-keypair JSON); it is never echoed back via /status.
	ObjectBackend    *string `json:"object_backend"`
	ObjectBucket     *string `json:"object_bucket"`
	ObjectCredential *string `json:"object_credential"`
	// NewInstall gives up what another install of this app left in the
	// bucket (installmarker.go). It is an act, not a setting: never saved.
	NewInstall bool `json:"new_install"`
	// Escrowed-mode setup (sent via the API/CLI, not the portal form):
	// the MEK_org vault reference and the recovery policy.
	OrgMEKRef *string                `json:"org_mek_ref"`
	Recovery  *config.RecoveryPolicy `json:"recovery"`
	// Assistant-enclave RAG gate (§8.7 RAG-in-enclave): the accepted
	// assistant workload set, a comma-separated
	// list of app ids (OID 3.6) or code hashes (OID 3.2), one entry per
	// assistant enclave (confidential-ai, the Privasys Harness).
	AssistantEnclaveMeasurement *string `json:"assistant_enclave_measurement"`
}

// overlay applies the request on top of the current config (zero when
// unconfigured), honouring merge-by-omission.
func (req *configureRequest) overlay(cur *config.Config) *config.Config {
	cfg := &config.Config{}
	if cur != nil {
		*cfg = *cur
	}
	cfg.Mode = req.Mode
	if req.QuotaDefaultBytes != nil {
		cfg.QuotaDefaultBytes = *req.QuotaDefaultBytes
	}
	if req.MgmtBaseURL != nil {
		cfg.MgmtBaseURL = *req.MgmtBaseURL
	}
	if req.OIDCClientID != nil {
		cfg.OIDCClientID = *req.OIDCClientID
	}
	if req.UIOrigin != nil {
		cfg.UIOrigin = *req.UIOrigin
	}
	if req.OIDCAudience != nil {
		cfg.OIDCAudience = *req.OIDCAudience
	}
	if req.OIDCAudienceLogOnly != nil {
		cfg.OIDCAudienceLogOnly = *req.OIDCAudienceLogOnly
	}
	if req.AcceptApprovalTokens != nil {
		cfg.AcceptApprovalTokens = *req.AcceptApprovalTokens
	}
	if req.UIClientID != nil {
		cfg.UIClientID = *req.UIClientID
	}
	if req.OwnSubjects != nil {
		cfg.OwnSubjects = *req.OwnSubjects
	}
	if req.UIAudience != nil {
		cfg.UIAudience = *req.UIAudience
	}
	if req.EmbeddingsBaseURL != nil {
		cfg.EmbeddingsBaseURL = *req.EmbeddingsBaseURL
	}
	if req.ChatModel != nil {
		cfg.ChatModel = *req.ChatModel
	}
	if req.EmbeddingsModel != nil {
		cfg.EmbeddingsModel = *req.EmbeddingsModel
	}
	if req.RerankModel != nil {
		cfg.RerankModel = *req.RerankModel
	}
	if req.SummariseOnIngest != nil {
		cfg.SummariseOnIngest = *req.SummariseOnIngest
	}
	if req.EmbeddingsAPIKey != nil {
		cfg.EmbeddingsAPIKey = *req.EmbeddingsAPIKey
	}
	if req.EmbeddingsDependency != nil {
		cfg.EmbeddingsDependency = *req.EmbeddingsDependency
	}
	if req.EmbeddingsAllowDebug != nil {
		cfg.EmbeddingsAllowDebug = *req.EmbeddingsAllowDebug
	}
	if req.ObjectBackend != nil {
		cfg.ObjectBackend = *req.ObjectBackend
	}
	if req.ObjectBucket != nil {
		cfg.ObjectBucket = *req.ObjectBucket
	}
	if req.ObjectCredential != nil {
		cfg.ObjectCredential = *req.ObjectCredential
	}
	if req.OrgMEKRef != nil {
		cfg.OrgMEKRef = *req.OrgMEKRef
	}
	if req.Recovery != nil {
		cfg.Recovery = req.Recovery
	}
	if req.AssistantEnclaveMeasurement != nil {
		cfg.AssistantEnclaveMeasurement = *req.AssistantEnclaveMeasurement
	}
	return cfg
}

// handleConfigure is the role:config manifest tool. The enclave-os
// manager enforces the configure-authz standard (owner/admin role) on
// every externally reachable path, including direct RA-TLS; the app
// must not re-check the role because proxied configure calls do not
// carry the user's bearer verbatim.
func (s *Server) handleConfigure(w http.ResponseWriter, r *http.Request, p *Principal) {
	if err := s.configureAllowed(p); err != nil {
		httpError(w, http.StatusForbidden, err)
		return
	}
	var req configureRequest
	if err := readJSON(r, &req); err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	cfg := req.overlay(s.CurrentConfig())
	if err := cfg.Validate(); err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	// The mode is immutable once set: it is the attested promise the
	// instance made to its tenants (sovereign = no operator unlock path,
	// ever). Defaults may change; the mode may not.
	// own_subjects is one-way: turned off again, a new tenant's key would
	// fall back to a Drive subject as its owner (keyowner.go).
	if cur := s.CurrentConfig(); cur != nil && cur.OwnSubjects && !cfg.OwnSubjects {
		httpError(w, http.StatusConflict, errors.New("own_subjects cannot be turned off once on"))
		return
	}
	if cur := s.CurrentConfig(); cur != nil && cur.Mode != cfg.Mode {
		httpError(w, http.StatusConflict, errors.New("operating mode is immutable once set (current: "+string(cur.Mode)+")"))
		return
	}
	marker, err := s.checkInstallMarker(r.Context(), cfg, req.NewInstall)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, errOtherInstallsBucket) {
			status = http.StatusConflict
		}
		httpError(w, status, err)
		return
	}
	if err := s.SetConfig(cfg); err != nil {
		httpError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "configured", "mode": cfg.Mode, "install_marker": marker})
}

// configureAllowed requires an authenticated user principal (app grants
// can never configure). The owner/admin role itself is enforced by the
// enclave-os runtime in front of the app; the residual localhost
// surface inside the TD is a fleet-level concern, not per-app.
func (s *Server) configureAllowed(p *Principal) error {
	if !p.IsUser() {
		return errors.New("app grants cannot configure the instance")
	}
	// Sealed-transport identity carries no roles, so it can never be an
	// owner/admin — reject it here as belt-and-braces (the enclave-os
	// runtime already withholds X-Privasys-Sub from configure).
	if p.Via == viaSealed {
		return errors.New("sealed-transport sessions cannot configure the instance")
	}
	return nil
}

// operatorAllowed is the instance operator's gate for every operator route
// (purge, subjects, drain, tenant-key admin): the caller must be the app's
// owner or admin as the runtime itself verified it, i.e. the runtime's
// X-Privasys-Configure-Authorized on a route the manifest declares "owner"
// (configureAuth turns it into viaConfigureGrant only when the runtime
// states PRIVASYS_CONFIGURE_GRANT=1). A user's bearer, a tool token, the
// wallet's Drive key, a sealed session or an app grant is refused.
func (s *Server) operatorAllowed(p *Principal) error {
	if p == nil || p.Via != viaConfigureGrant {
		return errors.New("only the instance operator (the app's owner or admin) may do this")
	}
	return nil
}
