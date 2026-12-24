// Package config holds the owner-submitted instance configuration,
// persisted on the sealed /data volume so a restart re-applies it (and
// re-lifts the manager's configure-then-freeze gate) with no owner
// present.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Mode is the instance operating mode. It says one thing: whether anyone
// besides a tenant can ever unlock tenant data. Immutable once set — it
// is part of the attested configuration both sides rely on.
type Mode string

const (
	// ModeSovereign: tenant keys have the tenant as the only owner; the
	// operator holds no key and no unlock path.
	ModeSovereign Mode = "sovereign"
	// ModeEscrowed: tenant keys additionally carry an escrow wrap under
	// the org master key, openable only via the audited recovery path.
	ModeEscrowed Mode = "escrowed"
)

// RecoveryPolicy governs escrowed-mode recovery (recover_tenant). It is
// part of the attested configuration, so an escrowed instance's users
// can read exactly which policy governs unlocking their data.
type RecoveryPolicy struct {
	// Issuer is the OIDC issuer that authenticates approvers. Enterprises
	// use their own IdP, so this is not necessarily privasys.id.
	Issuer string `json:"issuer"`
	// Quorum is k: how many distinct approvals a recovery needs.
	Quorum int `json:"quorum"`
	// Approvers are the permitted approver subjects. Empty means the
	// ApproverRole is used instead.
	Approvers []string `json:"approvers,omitempty"`
	// ApproverRole is a role string checked against the token's roles
	// claim when Approvers is empty (the org's IdP mints its own roles).
	ApproverRole string `json:"approver_role,omitempty"`
	// Requesters / RequesterRole govern who may FILE a recovery request
	// (requesting never counts toward the quorum). When both are empty,
	// any approver may request.
	Requesters    []string `json:"requesters,omitempty"`
	RequesterRole string   `json:"requester_role,omitempty"`
	// Disclose records that every recovery is disclosed to the affected
	// user. Forced true — it is the contract of escrowed mode.
	Disclose bool `json:"disclose"`
}

// subjectIn reports whether sub is in list.
func subjectIn(sub string, list []string) bool {
	for _, s := range list {
		if s == sub {
			return true
		}
	}
	return false
}

// ApproverAllowed reports whether (sub, roles) may approve a recovery.
func (p *RecoveryPolicy) ApproverAllowed(sub string, roles []string) bool {
	if len(p.Approvers) > 0 {
		return subjectIn(sub, p.Approvers)
	}
	if p.ApproverRole != "" {
		return subjectIn(p.ApproverRole, roles)
	}
	return false
}

// RequesterAllowed reports whether (sub, roles) may file a recovery
// request. Falls back to the approver set when no requester rule is
// configured.
func (p *RecoveryPolicy) RequesterAllowed(sub string, roles []string) bool {
	if len(p.Requesters) > 0 && subjectIn(sub, p.Requesters) {
		return true
	}
	if p.RequesterRole != "" && subjectIn(p.RequesterRole, roles) {
		return true
	}
	if len(p.Requesters) == 0 && p.RequesterRole == "" {
		return p.ApproverAllowed(sub, roles)
	}
	return false
}

// Config is the persisted instance configuration.
type Config struct {
	Mode              Mode  `json:"mode"`
	QuotaDefaultBytes int64 `json:"quota_default_bytes,omitempty"`

	// MgmtBaseURL is the control-plane API base (e.g.
	// https://api.developer.test.privasys.org). When set, the instance
	// refreshes stale vault attestation tokens itself via its
	// manager-minted app identity instead of waiting for an owner
	// re-arm. Mutable (an ops setting, not part of the trust contract).
	MgmtBaseURL string `json:"mgmt_base_url,omitempty"`

	// OIDCClientID is the OAuth client the Drive front end presents at the
	// IdP's /authorize. Attribute billing grants are bound to one client
	// id, so a share that requires paid attributes cannot be funded until
	// this is set; without it, required attributes stay self-asserted.
	// Mutable ops setting.
	//
	// It is also the client a link's visitor signs in with (linkClientId,
	// webui.go), and must stay so, and never be a tool client: a paid
	// attribute's proof is made out to the subject that client sees, and is
	// compared with the subject of the visitor's session, which is the same
	// one only while both come from one client. A tool client's session
	// carries the app's own subject instead, and every proof would be refused.
	OIDCClientID string `json:"oidc_client_id,omitempty"`

	// OwnSubjects is set in the switch window, when Drive signs people in
	// with subjects of its own instead of the shared client's account id.
	// From then on a personal key's owner is only ever the tenant's
	// recorded owner_account: a tenant without one is refused, never owned
	// by a Drive subject (keyowner.go). Mutable ops setting.
	OwnSubjects bool `json:"own_subjects,omitempty"`

	// UIOrigin is the one address people open Drive at, a direct name
	// such as https://drive.privasys.org. When set, a page asked for on any
	// other host (the platform hostname) is redirected there: sign-in is
	// registered for that origin only, share links take the address of the
	// page they were made on, and only a direct name carries a link opened
	// without a sign-in. Mutable ops setting.
	UIOrigin string `json:"ui_origin,omitempty"`

	// AppMessages is no longer read: share requests and decisions always go
	// to the wallet as app forms and app messages. Kept so a saved config
	// that carries it still loads.
	AppMessages bool `json:"app_messages,omitempty"`

	// OIDCAudience is the comma-separated list of audiences a user bearer
	// must carry (the platform audience of this environment, and this
	// app's own). Empty keeps the built-in default list. Mutable ops
	// setting; OIDCAudienceLogOnly accepts a token outside the list and
	// logs its audience instead, to check a list against real traffic.
	OIDCAudience        string `json:"oidc_audience,omitempty"`
	OIDCAudienceLogOnly bool   `json:"oidc_audience_log_only,omitempty"`
	// AcceptApprovalTokens lets a re-arm take the holder's vault-approval
	// token (binding 2). Off by default: an approval token is also a bearer
	// the platform may accept as the owner until the runtime and the control
	// plane refuse vault_op bearers, so the operator turns it on only then.
	AcceptApprovalTokens bool `json:"accept_approval_tokens,omitempty"`

	// UIAudience is the audience the web front asks privasys.id for (the
	// platform audience of this environment). Empty: the sign-in
	// default. Mutable ops setting.
	UIAudience string `json:"ui_audience,omitempty"`
	// UIClientID is the OAuth client the web front signs in with: on dev
	// the test platform's own client, so dev and production sessions never
	// mix. Empty: the front's built-in client. Mutable ops setting.
	UIClientID string `json:"ui_client_id,omitempty"`

	// Semantic-index embedding backend: an OpenAI-compatible embeddings
	// endpoint (the confidential-AI fleet), tried first; the local CPU
	// embedder is the fallback. Mutable ops settings.
	EmbeddingsBaseURL string `json:"embeddings_base_url,omitempty"`
	EmbeddingsModel   string `json:"embeddings_model,omitempty"`

	// ChatModel is the fleet chat model used for digests and summaries
	// (§8.7). It rides the SAME fleet host + attested-dependency pin as
	// embeddings (embeddings_base_url), so every plaintext-to-fleet flow
	// stays inside Drive's disclosed boundary; only the model name and
	// the OpenAI-compatible chat endpoint differ. Empty disables
	// Drive-side generation (finalize_conversation returns unavailable).
	ChatModel        string `json:"chat_model,omitempty"`
	EmbeddingsAPIKey string `json:"embeddings_api_key,omitempty"`

	// EmbeddingsDependency pins the fleet's attested identity: the
	// canonical dependency-set JSON as stored on the app record
	// ({"entries":[{"app_id","measurements","required_oids",...}]}).
	// When set, every embeddings call dials RA-TLS and refuses a peer
	// that does not match the pin — fail closed; when empty the client
	// speaks plain HTTPS (off-platform endpoints only: the fleet
	// requires the attested path). Part of the attested configuration
	// users can read via /status.
	EmbeddingsDependency string `json:"embeddings_dependency,omitempty"`
	// EmbeddingsAllowDebug permits dev-profile fleet images on the
	// pinned dial. Development environments only.
	EmbeddingsAllowDebug bool `json:"embeddings_allow_debug,omitempty"`

	// RerankModel is the fleet cross-encoder behind /v1/rerank (§8.4):
	// when set, semantic search recalls up to 50 candidates by vector
	// and returns the reranker's top hits. Same host + pin as
	// embeddings. Empty keeps vector order.
	RerankModel string `json:"rerank_model,omitempty"`
	// SummariseOnIngest turns on §8.5 section summaries and document
	// descriptions: one chat call per section at INDEX time, so file
	// plaintext reaches the fleet at ingestion, not only at query time.
	// Part of the attested configuration users can read via /status;
	// a folder opts out with no_summaries. Needs chat_model.
	SummariseOnIngest bool `json:"summarise_on_ingest,omitempty"`

	// AssistantEnclaveMeasurement is the set of assistant enclaves accepted
	// on the "assistant enclave acting for a user" inbound path (§8.7
	// RAG-in-enclave): a comma-separated list of app ids (OID 3.6) or code
	// hashes (OID 3.2). The caller must arrive over inbound mutual RA-TLS and
	// its enclave-os-verified identity must match an entry. Empty disables
	// the path (fail closed). Part of the attested configuration users can
	// read via /status.
	AssistantEnclaveMeasurement string `json:"assistant_enclave_measurement,omitempty"`

	// Instance object backend — the store for the encrypted chunk bodies
	// (a backend only ever sees opaque AEAD ciphertext). Owner-set through
	// the configure+freeze flow rather than deploy-time env, because the
	// platform injects no operator env into container apps. ObjectBackend
	// selects the store: "gcs" | "s3" | "ovh" | "" / "local" (the sealed
	// /data volume, the default). ObjectBucket is the bucket name.
	// ObjectCredential is the secret access material — a GCS service-account
	// JSON for "gcs", or an s3-keypair JSON
	// ({access_key_id,secret_access_key,region,endpoint}) for "s3"/"ovh".
	// It rides the sealed /data config (same at-rest protection as
	// embeddings_api_key); it is NOT disclosed via /status. A tenant may
	// still BYO its own bucket on top of this instance default.
	ObjectBackend    string `json:"object_backend,omitempty"`
	ObjectBucket     string `json:"object_bucket,omitempty"`
	ObjectCredential string `json:"object_credential,omitempty"`

	// Escrowed-mode fields. OrgMEKRef is the vault reference (a
	// vaultmek.Ref JSON) for MEK_org — the org's BYOK master key, a
	// RawShare the attested build reconstructs in-enclave to escrow-wrap
	// tenant MEKs. Recovery is the policy governing recover_tenant.
	OrgMEKRef string          `json:"org_mek_ref,omitempty"`
	Recovery  *RecoveryPolicy `json:"recovery,omitempty"`
}

// IsOrigin reports whether s is an https origin: a scheme and a host, with
// no path, query or credentials.
func IsOrigin(s string) bool {
	host, ok := strings.CutPrefix(s, "https://")
	return ok && host != "" && !strings.ContainsAny(host, "/?#@ ")
}

// DefaultIssuer is used when a recovery policy omits its issuer.
const DefaultIssuer = "https://privasys.id"

// Validate rejects malformed configurations.
func (c *Config) Validate() error {
	if c.MgmtBaseURL != "" &&
		!strings.HasPrefix(c.MgmtBaseURL, "https://") && !strings.HasPrefix(c.MgmtBaseURL, "http://") {
		return errors.New("mgmt_base_url must be an http(s) URL")
	}
	for _, a := range strings.Split(c.OIDCAudience, ",") {
		if a = strings.TrimSpace(a); a != "" && strings.ContainsAny(a, badAudienceChars) {
			return fmt.Errorf("oidc_audience: %q is not an audience", a)
		}
	}
	if strings.ContainsAny(c.UIClientID, ","+badAudienceChars) {
		return errors.New("ui_client_id must be a single client id")
	}
	if strings.ContainsAny(c.UIAudience, ","+badAudienceChars) {
		return errors.New("ui_audience must be a single audience")
	}
	if c.UIOrigin != "" && !IsOrigin(c.UIOrigin) {
		return errors.New("ui_origin must be an https origin, such as https://drive.example.org")
	}
	switch c.ObjectBackend {
	case "", "local", "gcs", "s3", "ovh":
	default:
		return fmt.Errorf("object_backend must be one of gcs, s3, ovh, local (got %q)", c.ObjectBackend)
	}
	if c.ObjectBackend == "gcs" || c.ObjectBackend == "s3" || c.ObjectBackend == "ovh" {
		if c.ObjectBucket == "" {
			return errors.New("object_backend " + c.ObjectBackend + " requires object_bucket")
		}
		if c.ObjectCredential == "" {
			return errors.New("object_backend " + c.ObjectBackend + " requires object_credential")
		}
	}
	switch c.Mode {
	case ModeSovereign:
		return nil
	case ModeEscrowed:
		if c.OrgMEKRef == "" && c.Recovery == nil {
			// Two-step setup: the configure-then-freeze gate blocks the
			// provision_org_mek tool until the first configure, so an
			// escrowed instance may configure with the escrow PENDING.
			// It is fail-closed meanwhile: tenant provisioning refuses
			// until the wrap can be produced, and recovery is unavailable.
			return nil
		}
		if c.OrgMEKRef == "" {
			return errors.New("escrowed mode requires org_mek_ref (the MEK_org vault reference)")
		}
		if c.Recovery == nil {
			return errors.New("escrowed mode requires a recovery policy")
		}
		if c.Recovery.Quorum < 1 {
			return errors.New("recovery.quorum must be at least 1")
		}
		if len(c.Recovery.Approvers) == 0 && c.Recovery.ApproverRole == "" {
			return errors.New("recovery needs approvers (a subject list) or approver_role")
		}
		if len(c.Recovery.Approvers) > 0 && len(c.Recovery.Approvers) < c.Recovery.Quorum {
			return fmt.Errorf("recovery lists %d approvers but needs a quorum of %d",
				len(c.Recovery.Approvers), c.Recovery.Quorum)
		}
		if c.Recovery.Issuer == "" {
			c.Recovery.Issuer = DefaultIssuer
		}
		c.Recovery.Disclose = true // the escrowed contract: recovery is always disclosed
		return nil
	case "":
		return errors.New("mode required (sovereign|escrowed)")
	default:
		return fmt.Errorf("unknown mode %q (sovereign|escrowed)", c.Mode)
	}
}

func path(stateDir string) string { return filepath.Join(stateDir, "config.json") }

// Load reads the persisted config from stateDir. Returns (nil, nil) when
// none has been saved yet.
func Load(stateDir string) (*Config, error) {
	b, err := os.ReadFile(path(stateDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("config: parse %s: %w", path(stateDir), err)
	}
	return &c, nil
}

// Save atomically persists c to stateDir.
func (c *Config) Save(stateDir string) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := path(stateDir) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path(stateDir))
}

// badAudienceChars may not appear in an audience (oidc_audience,
// ui_audience): whitespace, quotes and markup.
const badAudienceChars = " \t\r\n\"'<>"
