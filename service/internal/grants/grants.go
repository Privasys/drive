// Package grants implements Privasys Drive's three-audience sharing
// model:
//
//   - subject:<sub>     user-to-user share (wallet re-wraps the CEK)
//   - link              anonymous static link (URL fragment-secret)
//   - app:<mrtd>        third-party platform app via signed AppGrant
//
// Grants are stored in the index (table `grants`) and enforced inside
// the API layer. Revocation is immediate (sets `revoked_at`).
package grants

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Subject prefixes used in the `subject` column.
const (
	SubjectUser = "subject:" // followed by OIDC sub
	SubjectLink = "link"     // sentinel — no further data
	// SubjectApp is followed by the approved workload's identity in lowercase
	// hex: its app id (OID 3.6, 32 chars) by preference, or its code hash
	// (OID 3.2, 64 chars). Rows written before this convention may carry a
	// 96-char MRTD. The subject is provenance for display and audit; the
	// credential is BindingPubkey. It is additionally enforced against the
	// enclave-os-verified peer identity when a caller dials with an attested
	// client cert — an MRTD-form subject can never satisfy that check, since
	// the peer headers carry the app id and code hash, not the host MRTD.
	SubjectApp       = "app:"
	SubjectAssistant = "assistant" // sentinel — the Drive AI Tool (§8.7 AI scope)
	// SubjectAssistantFor is followed by a recipient's OIDC sub: it marks a
	// share that recipient received as readable by THEIR assistant (it was
	// opened through the assistant). It grants nothing alone; reads also
	// need the recipient's own live share on the node.
	SubjectAssistantFor = "assistant-for:"
)

// NormaliseAppSubject returns the canonical identity payload of an app
// subject (lowercase hex, dashes stripped, with or without the "app:"
// prefix on input): 32 hex chars for an app id, 64 for a code hash, 96 for
// a legacy MRTD. It returns "" for anything else, so a malformed subject is
// refused at creation rather than silently never matching a caller.
func NormaliseAppSubject(subject string) string {
	s := strings.TrimPrefix(subject, SubjectApp)
	s = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "-", "")
	switch len(s) {
	case 32, 64, 96:
	default:
		return ""
	}
	if _, err := hex.DecodeString(s); err != nil {
		return ""
	}
	return s
}

// Scope flags. Stored as a comma-joined string for portability.
type Scope string

const (
	ScopeRead   Scope = "read"
	ScopeWrite  Scope = "write"
	ScopeShare  Scope = "share"
	ScopeDelete Scope = "delete"
)

// Grant is the persisted form of a share / app-grant record.
type Grant struct {
	ID            string
	TenantID      string
	NodeID        string
	Subject       string
	Scope         []Scope
	CreatedBy     string
	CreatedAt     time.Time
	ExpiresAt     *time.Time
	RevokedAt     *time.Time
	BindingPubkey string // for SubjectApp — base64 ed25519 public key
	Meta          string // free-form JSON (UI label, etc.)
}

// Repo persists and queries grants. It is parameterised by the same
// `?`-style placeholder rewriter as store.Store.
type Repo struct {
	DB       *sql.DB
	Postgres bool
	NowFn    func() time.Time
	IDFn     func() string
}

// New returns a Repo bound to db.
func New(db *sql.DB, postgres bool) *Repo {
	return &Repo{DB: db, Postgres: postgres,
		NowFn: func() time.Time { return time.Now().UTC() },
		IDFn:  func() string { return uuid.NewString() },
	}
}

func (r *Repo) q(query string) string {
	if !r.Postgres {
		return query
	}
	var b strings.Builder
	i := 1
	for _, ch := range query {
		if ch == '?' {
			fmt.Fprintf(&b, "$%d", i)
			i++
			continue
		}
		b.WriteRune(ch)
	}
	return b.String()
}

// Create persists a new grant and fills g.ID + g.CreatedAt.
func (r *Repo) Create(ctx context.Context, g *Grant) error {
	if g.ID == "" {
		g.ID = r.IDFn()
	}
	if g.CreatedAt.IsZero() {
		g.CreatedAt = r.NowFn()
	}
	scope := joinScopes(g.Scope)
	var exp any
	if g.ExpiresAt != nil {
		exp = *g.ExpiresAt
	}
	_, err := r.DB.ExecContext(ctx, r.q(
		`INSERT INTO grants(id, tenant_id, node_id, subject, scope, created_by,
		                    created_at, expires_at, revoked_at, binding_pubkey, meta)
		 VALUES (?,?,?,?,?,?,?,?,NULL,?,?)`),
		g.ID, g.TenantID, nullableString(g.NodeID), g.Subject, scope, g.CreatedBy,
		g.CreatedAt, exp, nullableString(g.BindingPubkey), nullableString(g.Meta))
	return err
}

// Get returns a grant by id (any tenant — the caller matches the token's
// tenant against the row).
func (r *Repo) Get(ctx context.Context, id string) (*Grant, error) {
	rows, err := r.DB.QueryContext(ctx, r.q(
		`SELECT id, tenant_id, node_id, subject, scope, created_by, created_at,
		        expires_at, revoked_at, binding_pubkey, meta
		 FROM grants WHERE id = ?`), id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return nil, sql.ErrNoRows
	}
	return scanGrant(rows)
}

// UpdateMeta replaces an active grant's Meta JSON. A share link's
// identity and secret outlive the single-use billing grant attached to
// it, so re-funding the link for the next recipient rewrites Meta in
// place rather than minting a second link.
func (r *Repo) UpdateMeta(ctx context.Context, tenantID, id, meta string) error {
	res, err := r.DB.ExecContext(ctx, r.q(
		`UPDATE grants SET meta = ? WHERE tenant_id = ? AND id = ? AND revoked_at IS NULL`),
		nullableString(meta), tenantID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// LinkMetaMentions reports whether any share link's Meta, in any tenant and
// revoked or not, contains s: for an identifier no link holds by accident.
func (r *Repo) LinkMetaMentions(ctx context.Context, s string) (bool, error) {
	var n int
	err := r.DB.QueryRowContext(ctx, r.q(
		`SELECT COUNT(*) FROM grants WHERE subject = ? AND meta LIKE ?`),
		SubjectLink, "%"+s+"%").Scan(&n)
	return n > 0, err
}

// Revoke marks a grant revoked. Idempotent.
func (r *Repo) Revoke(ctx context.Context, tenantID, id string) error {
	_, err := r.DB.ExecContext(ctx, r.q(
		`UPDATE grants SET revoked_at = ? WHERE tenant_id = ? AND id = ? AND revoked_at IS NULL`),
		r.NowFn(), tenantID, id)
	return err
}

// Consume ends a single-use grant, atomically: it reports true to exactly one
// caller, the one whose update found the grant still open and unexpired. Two
// concurrent uses of the same grant therefore cannot both proceed. meta
// replaces the grant's meta in the same update (the record of its use).
func (r *Repo) Consume(ctx context.Context, id, meta string) (bool, error) {
	now := r.NowFn()
	res, err := r.DB.ExecContext(ctx, r.q(
		`UPDATE grants SET revoked_at = ?, meta = ?
		 WHERE id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`),
		now, nullableString(meta), id, now)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// ActiveForSubjectOnNode returns the active grant that shares nodeID
// (in tenantID) with a given recipient subject, or (nil, nil) when none
// exists. Used to authorise a recipient's read of a shared node. An
// empty nodeID means the tenant-wide grant (stored as NULL node_id,
// e.g. an escrowed recovery), matched with IS NULL.
func (r *Repo) ActiveForSubjectOnNode(ctx context.Context, tenantID, nodeID, subject string) (*Grant, error) {
	gs, err := r.ActiveAllForSubjectOnNode(ctx, tenantID, nodeID, subject)
	if err != nil || len(gs) == 0 {
		return nil, err
	}
	return gs[0], nil
}

// ActiveAllForSubjectOnNode is ActiveForSubjectOnNode returning every
// active grant, for a caller that must weigh each one.
func (r *Repo) ActiveAllForSubjectOnNode(ctx context.Context, tenantID, nodeID, subject string) ([]*Grant, error) {
	nodeClause := "node_id = ?"
	args := []any{tenantID, nodeID, SubjectUser + subject}
	if nodeID == "" {
		nodeClause = "node_id IS NULL"
		args = []any{tenantID, SubjectUser + subject}
	}
	rows, err := r.DB.QueryContext(ctx, r.q(
		`SELECT id, tenant_id, node_id, subject, scope, created_by, created_at,
		        expires_at, revoked_at, binding_pubkey, meta
		 FROM grants WHERE tenant_id = ? AND `+nodeClause+` AND subject = ? AND revoked_at IS NULL`),
		args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := r.NowFn()
	var out []*Grant
	for rows.Next() {
		g, serr := scanGrant(rows)
		if serr != nil {
			return nil, serr
		}
		if g.IsActive(now) {
			out = append(out, g)
		}
	}
	return out, rows.Err()
}

// ActiveRawSubjectOnNode is ActiveForSubjectOnNode with the subject used
// VERBATIM (no SubjectUser prefix) — for sentinel subjects like the
// assistant (§8.7 AI scope).
func (r *Repo) ActiveRawSubjectOnNode(ctx context.Context, tenantID, nodeID, subject string) (*Grant, error) {
	nodeClause := "node_id = ?"
	args := []any{tenantID, nodeID, subject}
	if nodeID == "" {
		nodeClause = "node_id IS NULL"
		args = []any{tenantID, subject}
	}
	rows, err := r.DB.QueryContext(ctx, r.q(
		`SELECT id, tenant_id, node_id, subject, scope, created_by, created_at,
		        expires_at, revoked_at, binding_pubkey, meta
		 FROM grants WHERE tenant_id = ? AND `+nodeClause+` AND subject = ? AND revoked_at IS NULL`),
		args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := r.NowFn()
	for rows.Next() {
		g, serr := scanGrant(rows)
		if serr != nil {
			return nil, serr
		}
		if g.IsActive(now) {
			return g, nil
		}
	}
	return nil, rows.Err()
}

// ListForRawSubject returns the active grants for a verbatim subject across
// every tenant (ListForSubject is the user-subject form of this).
func (r *Repo) ListForRawSubject(ctx context.Context, subject string) ([]*Grant, error) {
	rows, err := r.DB.QueryContext(ctx, r.q(
		`SELECT id, tenant_id, node_id, subject, scope, created_by, created_at,
		        expires_at, revoked_at, binding_pubkey, meta
		 FROM grants WHERE subject = ? AND revoked_at IS NULL ORDER BY created_at DESC`),
		subject)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := r.NowFn()
	var out []*Grant
	for rows.Next() {
		g, serr := scanGrant(rows)
		if serr != nil {
			return nil, serr
		}
		if g.IsActive(now) {
			out = append(out, g)
		}
	}
	return out, rows.Err()
}

// ListForTenantSubject returns a tenant's active grants for a verbatim
// subject (e.g. all assistant-scoped nodes).
func (r *Repo) ListForTenantSubject(ctx context.Context, tenantID, subject string) ([]*Grant, error) {
	rows, err := r.DB.QueryContext(ctx, r.q(
		`SELECT id, tenant_id, node_id, subject, scope, created_by, created_at,
		        expires_at, revoked_at, binding_pubkey, meta
		 FROM grants WHERE tenant_id = ? AND subject = ? AND revoked_at IS NULL ORDER BY created_at DESC`),
		tenantID, subject)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := r.NowFn()
	var out []*Grant
	for rows.Next() {
		g, serr := scanGrant(rows)
		if serr != nil {
			return nil, serr
		}
		if g.IsActive(now) {
			out = append(out, g)
		}
	}
	return out, rows.Err()
}

// ListForSubject returns the active grants shared with a recipient
// subject across all tenants (the recipient's inbound share inbox).
func (r *Repo) ListForSubject(ctx context.Context, subject string) ([]*Grant, error) {
	rows, err := r.DB.QueryContext(ctx, r.q(
		`SELECT id, tenant_id, node_id, subject, scope, created_by, created_at,
		        expires_at, revoked_at, binding_pubkey, meta
		 FROM grants WHERE subject = ? AND revoked_at IS NULL ORDER BY created_at DESC`),
		SubjectUser+subject)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := r.NowFn()
	var out []*Grant
	for rows.Next() {
		g, serr := scanGrant(rows)
		if serr != nil {
			return nil, serr
		}
		if g.IsActive(now) {
			out = append(out, g)
		}
	}
	return out, rows.Err()
}

// ListForNode returns the active grants for a node.
func (r *Repo) ListForNode(ctx context.Context, tenantID, nodeID string) ([]*Grant, error) {
	rows, err := r.DB.QueryContext(ctx, r.q(
		`SELECT id, tenant_id, node_id, subject, scope, created_by, created_at,
		        expires_at, revoked_at, binding_pubkey, meta
		 FROM grants WHERE tenant_id = ? AND node_id = ?`),
		tenantID, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Grant
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func scanGrant(rows *sql.Rows) (*Grant, error) {
	var (
		g          Grant
		nodeID     sql.NullString // NULL for tenant-wide grants
		scope      string
		expires    sql.NullTime
		revoked    sql.NullTime
		bindingKey sql.NullString
		meta       sql.NullString
	)
	if err := rows.Scan(&g.ID, &g.TenantID, &nodeID, &g.Subject, &scope, &g.CreatedBy,
		&g.CreatedAt, &expires, &revoked, &bindingKey, &meta); err != nil {
		return nil, err
	}
	g.NodeID = nodeID.String // "" when NULL (tenant-wide)
	g.Scope = splitScopes(scope)
	if expires.Valid {
		t := expires.Time
		g.ExpiresAt = &t
	}
	if revoked.Valid {
		t := revoked.Time
		g.RevokedAt = &t
	}
	if bindingKey.Valid {
		g.BindingPubkey = bindingKey.String
	}
	if meta.Valid {
		g.Meta = meta.String
	}
	return &g, nil
}

// IsActive reports whether g is currently in force.
func (g *Grant) IsActive(now time.Time) bool {
	if g.RevokedAt != nil {
		return false
	}
	if g.ExpiresAt != nil && !g.ExpiresAt.After(now) {
		return false
	}
	return true
}

// HasScope reports whether g grants s.
func (g *Grant) HasScope(s Scope) bool {
	for _, x := range g.Scope {
		if x == s {
			return true
		}
	}
	return false
}

func joinScopes(ss []Scope) string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = string(s)
	}
	return strings.Join(out, ",")
}

func splitScopes(s string) []Scope {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]Scope, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, Scope(p))
		}
	}
	return out
}

func nullableString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// --- AppGrant token ---------------------------------------------------
//
// AppGrant tokens are detached, signed JSON envelopes. They are minted
// by the wallet (or by the service on the wallet's behalf) and presented
// by the platform app on every request:
//
//   Authorization: AppGrant <base64url(envelope)>.<base64url(signature)>
//
// The service verifies (1) the embedded signing public key matches the
// grant row's BindingPubkey, (2) the signature, (3) the envelope's exp,
// (4) the grant has not been revoked, and (5) the requested scope.

// Envelope is the JSON payload carried by an AppGrant token.
type Envelope struct {
	Iss   string  `json:"iss"`  // "https://privasys.id"
	Aud   string  `json:"aud"`  // "privasys-drive"
	Sub   string  `json:"sub"`  // tenant id
	Node  string  `json:"node"` // node id
	Scope []Scope `json:"scope"`
	MRTD  string  `json:"mrtd"` // hex-encoded
	JTI   string  `json:"jti"`  // == grant.ID for revocation lookup
	Iat   int64   `json:"iat"`
	Exp   int64   `json:"exp"`
	PK    string  `json:"pk"` // base64 ed25519 public key
}

// MintToken signs env with priv and returns the wire form.
func MintToken(priv ed25519.PrivateKey, env Envelope) (string, error) {
	body, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(priv, body)
	return base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// ParseToken decodes + signature-verifies a token. The caller must
// still verify (a) issuer/audience/expiry, (b) scope, (c) PK matches
// the persisted Grant.BindingPubkey, and (d) the grant is active.
func ParseToken(tok string) (*Envelope, error) {
	dot := strings.IndexByte(tok, '.')
	if dot <= 0 {
		return nil, errors.New("grants: malformed token")
	}
	body, err := base64.RawURLEncoding.DecodeString(tok[:dot])
	if err != nil {
		return nil, fmt.Errorf("grants: bad envelope: %w", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(tok[dot+1:])
	if err != nil {
		return nil, fmt.Errorf("grants: bad signature: %w", err)
	}
	var env Envelope
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("grants: bad envelope json: %w", err)
	}
	pk, err := base64.RawStdEncoding.DecodeString(env.PK)
	if err != nil {
		// Wallets sometimes use std padding.
		pk, err = base64.StdEncoding.DecodeString(env.PK)
		if err != nil {
			return nil, fmt.Errorf("grants: bad pk: %w", err)
		}
	}
	if len(pk) != ed25519.PublicKeySize {
		return nil, errors.New("grants: pk wrong length")
	}
	if !ed25519.Verify(pk, body, sig) {
		return nil, errors.New("grants: signature does not verify")
	}
	return &env, nil
}

// PubkeyThumbprint returns hex(SHA-256(pk)) for use as a stable id.
func PubkeyThumbprint(pk []byte) string { sum := sha256.Sum256(pk); return hex.EncodeToString(sum[:]) }

// ListForBindingKey returns the active app grants bound to the given base64
// Ed25519 public key, across all tenants (D7). An app that holds only its
// sealed key can rediscover every folder it was granted, so it need not
// persist a pointer to each grant. The caller authenticates by proving that
// key and its attested app id, the same identity the data plane checks.
func (r *Repo) ListForBindingKey(ctx context.Context, bindingPubkey string) ([]*Grant, error) {
	rows, err := r.DB.QueryContext(ctx, r.q(
		`SELECT id, tenant_id, node_id, subject, scope, created_by, created_at,
		        expires_at, revoked_at, binding_pubkey, meta
		 FROM grants
		 WHERE binding_pubkey = ? AND subject LIKE 'app:%' AND revoked_at IS NULL
		 ORDER BY created_at DESC`),
		bindingPubkey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := r.NowFn()
	var out []*Grant
	for rows.Next() {
		g, serr := scanGrant(rows)
		if serr != nil {
			return nil, serr
		}
		if g.IsActive(now) {
			out = append(out, g)
		}
	}
	return out, rows.Err()
}

// ListAppGrantsForTenant returns the active grants held by apps (subject
// "app:<id>") in a tenant, newest first: the "apps with access to my Drive"
// list. People-to-people shares and links are not included.
func (r *Repo) ListAppGrantsForTenant(ctx context.Context, tenantID string) ([]*Grant, error) {
	rows, err := r.DB.QueryContext(ctx, r.q(
		`SELECT id, tenant_id, node_id, subject, scope, created_by, created_at,
		        expires_at, revoked_at, binding_pubkey, meta
		 FROM grants WHERE tenant_id = ? AND subject LIKE 'app:%' AND revoked_at IS NULL ORDER BY created_at DESC`),
		tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := r.NowFn()
	var out []*Grant
	for rows.Next() {
		g, serr := scanGrant(rows)
		if serr != nil {
			return nil, serr
		}
		if g.IsActive(now) {
			out = append(out, g)
		}
	}
	return out, rows.Err()
}

// SharedNodeIDs reports which of nodeIDs somebody else can currently reach:
// the node carries a grant that is neither revoked nor expired, of any
// subject kind (a share link, a named recipient, an app).
//
// One query for a whole listing, so a browser can mark the shared folders
// without asking per row. The IN list is chunked so a large folder stays
// within either database's placeholder limit.
func (r *Repo) SharedNodeIDs(ctx context.Context, tenantID string, nodeIDs []string, now time.Time) (map[string]bool, error) {
	out := map[string]bool{}
	const chunk = 400
	for start := 0; start < len(nodeIDs); start += chunk {
		end := start + chunk
		if end > len(nodeIDs) {
			end = len(nodeIDs)
		}
		batch := nodeIDs[start:end]
		args := make([]any, 0, len(batch)+2)
		args = append(args, tenantID)
		marks := make([]string, len(batch))
		for i, id := range batch {
			marks[i] = "?"
			args = append(args, id)
		}
		args = append(args, now.UTC())
		rows, err := r.DB.QueryContext(ctx, r.q(
			`SELECT DISTINCT node_id FROM grants
			 WHERE tenant_id = ? AND node_id IN (`+strings.Join(marks, ",")+`)
			   AND revoked_at IS NULL
			   AND (expires_at IS NULL OR expires_at > ?)`), args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return nil, err
			}
			out[id] = true
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	return out, nil
}
