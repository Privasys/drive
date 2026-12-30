package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// CreateTenant inserts a new tenant and records ownerSub as its owner.
// User tenants have exactly one member — the owner — which is what the
// API's access checks key on; Enterprise tenants start with the creator
// as owner and grow via AddMember.
func (s *Store) CreateTenant(ctx context.Context, t *Tenant, ownerSub string) error {
	if t.ID == "" {
		t.ID = NewID()
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = Now()
	}
	if t.Kind != TenantUser && t.Kind != TenantEnterprise {
		return fmt.Errorf("%w: tenant kind %q", ErrInvalidInput, t.Kind)
	}
	if ownerSub == "" {
		return fmt.Errorf("%w: tenant owner required", ErrInvalidInput)
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, s.q(
		`INSERT INTO tenants(id, kind, name, created_at) VALUES (?, ?, ?, ?)`),
		t.ID, string(t.Kind), t.Name, t.CreatedAt); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.q(
		`INSERT INTO members(tenant_id, user_sub, role) VALUES (?, ?, ?)`),
		t.ID, ownerSub, string(RoleOwner)); err != nil {
		return err
	}
	return tx.Commit()
}

// GetTenant fetches a tenant by id.
func (s *Store) GetTenant(ctx context.Context, id string) (*Tenant, error) {
	row := s.DB.QueryRowContext(ctx, s.q(`SELECT id, kind, name, created_at FROM tenants WHERE id = ?`), id)
	var t Tenant
	var kind string
	if err := row.Scan(&t.ID, &kind, &t.Name, &t.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	t.Kind = TenantKind(kind)
	return &t, nil
}

// AddMember adds (or updates) a user as a member of an enterprise tenant.
func (s *Store) AddMember(ctx context.Context, m *Member) error {
	t, err := s.GetTenant(ctx, m.TenantID)
	if err != nil {
		return err
	}
	if t.Kind != TenantEnterprise {
		return fmt.Errorf("%w: members allowed only on enterprise tenants", ErrInvalidInput)
	}
	switch m.Role {
	case RoleOwner, RoleAdmin, RoleContributor, RoleReader:
	default:
		return fmt.Errorf("%w: role %q", ErrInvalidInput, m.Role)
	}
	// Upsert that works on both SQLite and Postgres.
	_, err = s.DB.ExecContext(ctx, s.q(
		`INSERT INTO members(tenant_id, user_sub, role) VALUES (?, ?, ?)
		 ON CONFLICT(tenant_id, user_sub) DO UPDATE SET role = excluded.role`),
		m.TenantID, m.UserSub, string(m.Role))
	return err
}

// ListMembers returns a tenant's members with their roles.
func (s *Store) ListMembers(ctx context.Context, tenantID string) ([]*Member, error) {
	rows, err := s.DB.QueryContext(ctx, s.q(
		`SELECT tenant_id, user_sub, role FROM members WHERE tenant_id = ? ORDER BY user_sub`),
		tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Member
	for rows.Next() {
		var m Member
		var role string
		if err := rows.Scan(&m.TenantID, &m.UserSub, &role); err != nil {
			return nil, err
		}
		m.Role = MemberRole(role)
		out = append(out, &m)
	}
	return out, rows.Err()
}

// RemoveMember drops a member from a tenant.
func (s *Store) RemoveMember(ctx context.Context, tenantID, userSub string) error {
	res, err := s.DB.ExecContext(ctx, s.q(
		`DELETE FROM members WHERE tenant_id = ? AND user_sub = ?`), tenantID, userSub)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// CountOwners returns how many members hold the owner role — the guard
// against removing or demoting a tenant's last owner.
func (s *Store) CountOwners(ctx context.Context, tenantID string) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, s.q(
		`SELECT COUNT(*) FROM members WHERE tenant_id = ? AND role = ?`),
		tenantID, string(RoleOwner)).Scan(&n)
	return n, err
}

// SoleOwnerOf returns the subject of the tenant's one owner, or an error
// when it has none or several.
func (s *Store) SoleOwnerOf(ctx context.Context, tenantID string) (string, error) {
	rows, err := s.DB.QueryContext(ctx, s.q(
		`SELECT user_sub FROM members WHERE tenant_id = ? AND role = ? LIMIT 2`),
		tenantID, string(RoleOwner))
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var subs []string
	for rows.Next() {
		var sub string
		if err := rows.Scan(&sub); err != nil {
			return "", err
		}
		subs = append(subs, sub)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if len(subs) != 1 {
		return "", fmt.Errorf("store: tenant %s has %d owners, not one", tenantID, len(subs))
	}
	return subs[0], nil
}

// TenantKeySwitch carries the re-keying callbacks for SwitchTenantKeys. Both
// are required: every artifact keyed off the tenant MEK must move in the one
// transaction, or the tenant is left half-readable.
type TenantKeySwitch struct {
	// Node re-keys a node row in place: a fresh name HMAC for every node,
	// and a re-wrapped CEK for the ones that carry content.
	Node func(*Node) error
	// CEK re-wraps a stored wrapped-CEK blob from the old DEK to the new
	// one. Used for rows that carry a CEK but no name of their own — the
	// retained revisions in file_versions.
	CEK func([]byte) ([]byte, error)
}

// TenantKeySwitchCounts reports what a switch moved, for the operator log.
type TenantKeySwitchCounts struct {
	Nodes    int
	Versions int
}

// SwitchTenantKeys atomically migrates a tenant to a new master key: every
// node (re-wrapped CEK for files, fresh name HMAC for all) and every retained
// revision's own wrapped CEK are re-keyed, and the tenant's mek_ref is
// committed in the SAME transaction — so a crash leaves the tenant fully on
// the old key or fully on the new one, never in between.
func (s *Store) SwitchTenantKeys(ctx context.Context, tenantID, mekRef string, sw TenantKeySwitch) (TenantKeySwitchCounts, error) {
	var zero TenantKeySwitchCounts
	if sw.Node == nil || sw.CEK == nil {
		return zero, fmt.Errorf("%w: tenant key switch needs both re-wrap callbacks", ErrInvalidInput)
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, s.q(
		`SELECT id, tenant_id, parent_id, kind, name, name_hmac, mime_hint, plain_size,
		        wrapped_cek, manifest_ref, merkle_root, acl_override, created_at, updated_at, rev
		 FROM nodes WHERE tenant_id = ?`), tenantID)
	if err != nil {
		return zero, err
	}
	var nodes []*Node
	for rows.Next() {
		n, serr := scanNode(rows)
		if serr != nil {
			rows.Close()
			return zero, serr
		}
		nodes = append(nodes, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return zero, err
	}

	for _, n := range nodes {
		if err := sw.Node(n); err != nil {
			return zero, fmt.Errorf("rewrap node %s: %w", n.ID, err)
		}
		if _, err := tx.ExecContext(ctx, s.q(
			`UPDATE nodes SET wrapped_cek = ?, name_hmac = ? WHERE tenant_id = ? AND id = ?`),
			nullableBytes(n.WrappedCEK), n.NameHMAC, tenantID, n.ID); err != nil {
			return zero, err
		}
	}
	// Retained revisions carry their OWN wrapped CEK (file_versions, one row
	// per kept revision, addressing that revision's manifest). They are
	// wrapped under the same tenant DEK as the current content, so a MEK
	// switch that sweeps only `nodes` leaves every previous version of every
	// file undecryptable. Sweep them in the SAME transaction: a partial
	// switch must never be observable.
	vrows, err := tx.QueryContext(ctx, s.q(
		`SELECT node_id, rev, wrapped_cek FROM file_versions
		 WHERE tenant_id = ? AND wrapped_cek IS NOT NULL`), tenantID)
	if err != nil {
		return zero, err
	}
	type versionKey struct {
		nodeID string
		rev    int64
		cek    []byte
	}
	var versions []versionKey
	for vrows.Next() {
		var vk versionKey
		if serr := vrows.Scan(&vk.nodeID, &vk.rev, &vk.cek); serr != nil {
			vrows.Close()
			return zero, serr
		}
		versions = append(versions, vk)
	}
	vrows.Close()
	if err := vrows.Err(); err != nil {
		return zero, err
	}
	swept := 0
	for _, vk := range versions {
		if len(vk.cek) == 0 {
			continue
		}
		rewrapped, rerr := sw.CEK(vk.cek)
		if rerr != nil {
			return zero, fmt.Errorf("rewrap revision %s/%d: %w", vk.nodeID, vk.rev, rerr)
		}
		if _, err := tx.ExecContext(ctx, s.q(
			`UPDATE file_versions SET wrapped_cek = ? WHERE tenant_id = ? AND node_id = ? AND rev = ?`),
			nullableBytes(rewrapped), tenantID, vk.nodeID, vk.rev); err != nil {
			return zero, err
		}
		swept++
	}

	res, err := tx.ExecContext(ctx, s.q(
		`UPDATE tenants SET mek_ref = ? WHERE id = ?`), mekRef, tenantID)
	if err != nil {
		return zero, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return zero, ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return zero, err
	}
	return TenantKeySwitchCounts{Nodes: len(nodes), Versions: swept}, nil
}

// ReplaceTenantMekRef writes the tenant's vault MEK reference (JSON) over the
// one that was read, and reports false when another is there by now.
func (s *Store) ReplaceTenantMekRef(ctx context.Context, tenantID, read, ref string) (bool, error) {
	res, err := s.DB.ExecContext(ctx, s.q(
		`UPDATE tenants SET mek_ref = ? WHERE id = ? AND COALESCE(mek_ref, '') = ?`), ref, tenantID, read)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// TenantMekRef returns the tenant's persisted vault MEK reference, or
// "" when the tenant still uses the instance MEK.
func (s *Store) TenantMekRef(ctx context.Context, tenantID string) (string, error) {
	row := s.DB.QueryRowContext(ctx, s.q(
		`SELECT COALESCE(mek_ref, '') FROM tenants WHERE id = ?`), tenantID)
	var ref string
	if err := row.Scan(&ref); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", err
	}
	return ref, nil
}

// SetTenantBucketCred persists (or swaps, on rotation) the tenant's
// sealed BYO bucket credential (JSON). Empty clears it.
func (s *Store) SetTenantBucketCred(ctx context.Context, tenantID, cred string) error {
	var v any
	if cred != "" {
		v = cred
	}
	res, err := s.DB.ExecContext(ctx, s.q(
		`UPDATE tenants SET bucket_cred = ? WHERE id = ?`), v, tenantID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// TenantBucketCred returns the tenant's sealed bucket credential (JSON),
// or "" when none is set.
func (s *Store) TenantBucketCred(ctx context.Context, tenantID string) (string, error) {
	row := s.DB.QueryRowContext(ctx, s.q(
		`SELECT COALESCE(bucket_cred, '') FROM tenants WHERE id = ?`), tenantID)
	var cred string
	if err := row.Scan(&cred); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", err
	}
	return cred, nil
}

// TenantMembership pairs a tenant with the member's role in it.
type TenantMembership struct {
	Tenant Tenant
	Role   MemberRole
}

// TenantsOf returns every tenant sub is a member of, with the role.
func (s *Store) TenantsOf(ctx context.Context, sub string) ([]TenantMembership, error) {
	rows, err := s.DB.QueryContext(ctx, s.q(
		`SELECT t.id, t.kind, t.name, t.created_at, m.role
		 FROM members m JOIN tenants t ON t.id = m.tenant_id
		 WHERE m.user_sub = ? ORDER BY t.created_at`), sub)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TenantMembership
	for rows.Next() {
		var tm TenantMembership
		var kind, role string
		if err := rows.Scan(&tm.Tenant.ID, &kind, &tm.Tenant.Name, &tm.Tenant.CreatedAt, &role); err != nil {
			return nil, err
		}
		tm.Tenant.Kind = TenantKind(kind)
		tm.Role = MemberRole(role)
		out = append(out, tm)
	}
	return out, rows.Err()
}

// PersonalTenantOf returns the User-kind tenant sub owns, or ErrNotFound.
// The API keeps this unique per sub (get-or-create on first login).
func (s *Store) PersonalTenantOf(ctx context.Context, sub string) (*Tenant, error) {
	row := s.DB.QueryRowContext(ctx, s.q(
		`SELECT t.id, t.kind, t.name, t.created_at
		 FROM members m JOIN tenants t ON t.id = m.tenant_id
		 WHERE m.user_sub = ? AND m.role = ? AND t.kind = ?
		 ORDER BY t.created_at LIMIT 1`), sub, string(RoleOwner), string(TenantUser))
	var t Tenant
	var kind string
	if err := row.Scan(&t.ID, &kind, &t.Name, &t.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	t.Kind = TenantKind(kind)
	return &t, nil
}

// MemberRoleOf returns the role of user_sub inside tenant, or ErrNotFound.
func (s *Store) MemberRoleOf(ctx context.Context, tenantID, userSub string) (MemberRole, error) {
	row := s.DB.QueryRowContext(ctx, s.q(
		`SELECT role FROM members WHERE tenant_id = ? AND user_sub = ?`),
		tenantID, userSub)
	var r string
	if err := row.Scan(&r); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", err
	}
	return MemberRole(r), nil
}

// CreateNode inserts a new folder or file. The caller is responsible
// for computing NameHMAC; the store enforces uniqueness within (tenant,
// parent). actor is recorded on the change feed for attribution.
func (s *Store) CreateNode(ctx context.Context, n *Node, actor string) error {
	if n.ID == "" {
		n.ID = NewID()
	}
	now := Now()
	if n.CreatedAt.IsZero() {
		n.CreatedAt = now
	}
	n.UpdatedAt = now
	if n.Kind != NodeFolder && n.Kind != NodeFile {
		return fmt.Errorf("%w: node kind %q", ErrInvalidInput, n.Kind)
	}
	if strings.TrimSpace(n.Name) == "" {
		return fmt.Errorf("%w: empty name", ErrInvalidInput)
	}
	if len(n.NameHMAC) == 0 {
		return fmt.Errorf("%w: missing name_hmac", ErrInvalidInput)
	}
	parent := nullable(n.ParentID)
	_, err := s.DB.ExecContext(ctx, s.q(
		`INSERT INTO nodes(
			id, tenant_id, parent_id, kind, name, name_hmac, mime_hint,
			plain_size, wrapped_cek, manifest_ref, merkle_root, acl_override,
			created_at, updated_at, created_by
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`),
		n.ID, n.TenantID, parent, string(n.Kind), n.Name, n.NameHMAC, n.MimeHint,
		n.PlainSize, nullableBytes(n.WrappedCEK), nullableString(n.ManifestRef), nullableBytes(n.MerkleRoot), nullableBytes(n.ACLOverride),
		n.CreatedAt, n.UpdatedAt, actor,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return err
	}
	parentID := ""
	if n.ParentID.Valid {
		parentID = n.ParentID.String
	}
	s.recordChange(ctx, s.DB, n.TenantID, n.ID, "create", actor, parentID, n.Name, string(n.Kind), n.Rev)
	s.bumpRev(ctx, s.DB, n.TenantID, parentID)
	return nil
}

// UpdateNodeContent replaces a file node's stored-content pointers after
// its bytes were rewritten in place (e.g. a transcript append). Records a
// 'update' change and bumps updated_at.
func (s *Store) UpdateNodeContent(ctx context.Context, tenantID, id string, wrappedCEK, merkleRoot []byte, manifestRef string, plainSize int64, actor string) error {
	_, err := s.UpdateNodeContentCond(ctx, tenantID, id, wrappedCEK, merkleRoot, manifestRef, plainSize, actor, -1)
	return err
}

// UpdateNodeContentCond replaces a file node's content pointers, bumps its
// rev and records an 'update' change. When ifRev >= 0 the write is
// conditional: it applies only if the node's current rev equals ifRev, else
// it returns ErrStale (the D1 If-Match fence, so two writers cannot silently
// clobber one file). Returns the node's new rev.
func (s *Store) UpdateNodeContentCond(ctx context.Context, tenantID, id string, wrappedCEK, merkleRoot []byte, manifestRef string, plainSize int64, actor string, ifRev int64) (int64, error) {
	cond := ""
	args := []any{
		nullableBytes(wrappedCEK), nullableBytes(merkleRoot), nullableString(manifestRef),
		plainSize, tenantID, id,
	}
	if ifRev >= 0 {
		cond = " AND rev = ?"
		args = append(args, ifRev)
	}
	res, err := s.DB.ExecContext(ctx, s.q(
		`UPDATE nodes SET wrapped_cek = ?, merkle_root = ?, manifest_ref = ?,
		        plain_size = ?, updated_at = CURRENT_TIMESTAMP, rev = rev + 1
		 WHERE tenant_id = ? AND id = ?`+cond),
		args...)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		// Distinguish "no such node" from "rev did not match" so the caller
		// can answer 404 vs 412.
		if _, gerr := s.GetNode(ctx, tenantID, id); gerr != nil {
			return 0, ErrNotFound
		}
		if ifRev >= 0 {
			return 0, ErrStale
		}
		return 0, ErrNotFound
	}
	n, gerr := s.GetNode(ctx, tenantID, id)
	if gerr != nil {
		return 0, gerr
	}
	parentID := ""
	if n.ParentID.Valid {
		parentID = n.ParentID.String
	}
	s.recordChange(ctx, s.DB, tenantID, id, "update", actor, parentID, n.Name, string(n.Kind), n.Rev)
	return n.Rev, nil
}

// GetNode returns the node with the given id within a tenant.
func (s *Store) GetNode(ctx context.Context, tenantID, id string) (*Node, error) {
	row := s.DB.QueryRowContext(ctx, s.q(
		`SELECT id, tenant_id, parent_id, kind, name, name_hmac, mime_hint, plain_size,
		        wrapped_cek, manifest_ref, merkle_root, acl_override, created_at, updated_at, rev
		 FROM nodes WHERE tenant_id = ? AND id = ?`),
		tenantID, id)
	return scanNode(row)
}

// ListChildren returns the immediate children of parentID (or the root,
// when parentID == "").
func (s *Store) ListChildren(ctx context.Context, tenantID, parentID string) ([]*Node, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if parentID == "" {
		rows, err = s.DB.QueryContext(ctx, s.q(
			`SELECT id, tenant_id, parent_id, kind, name, name_hmac, mime_hint, plain_size,
			        wrapped_cek, manifest_ref, merkle_root, acl_override, created_at, updated_at, rev
			 FROM nodes WHERE tenant_id = ? AND parent_id IS NULL ORDER BY kind, name`),
			tenantID)
	} else {
		rows, err = s.DB.QueryContext(ctx, s.q(
			`SELECT id, tenant_id, parent_id, kind, name, name_hmac, mime_hint, plain_size,
			        wrapped_cek, manifest_ref, merkle_root, acl_override, created_at, updated_at, rev
			 FROM nodes WHERE tenant_id = ? AND parent_id = ? ORDER BY kind, name`),
			tenantID, parentID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Node
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// DeleteNode removes a single node (and its descendants for folders).
// actor is recorded on the change feed for attribution.
func (s *Store) DeleteNode(ctx context.Context, tenantID, id, actor string) error {
	top, err := s.GetNode(ctx, tenantID, id)
	if err != nil {
		return err
	}
	topParent := ""
	if top.ParentID.Valid {
		topParent = top.ParentID.String
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Recursive descent, carrying the facts a change row keeps for a node
	// that will no longer exist (where it was, what it was called).
	type gone struct {
		id, parent, name, kind string
		rev                    int64
	}
	queue := []gone{{top.ID, topParent, top.Name, string(top.Kind), top.Rev}}
	var visited []gone
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		visited = append(visited, cur)
		rows, err := tx.QueryContext(ctx, s.q(
			`SELECT id, name, kind, rev FROM nodes WHERE tenant_id = ? AND parent_id = ?`),
			tenantID, cur.id)
		if err != nil {
			return err
		}
		for rows.Next() {
			g := gone{parent: cur.id}
			if err := rows.Scan(&g.id, &g.name, &g.kind, &g.rev); err != nil {
				rows.Close()
				return err
			}
			queue = append(queue, g)
		}
		rows.Close()
	}
	for _, g := range visited {
		if _, err := tx.ExecContext(ctx, s.q(
			`DELETE FROM nodes WHERE tenant_id = ? AND id = ?`),
			tenantID, g.id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.q(
			`INSERT INTO changes(tenant_id, node_id, op, actor, parent_id, name, kind, rev)
			 VALUES (?, ?, 'delete', ?, ?, ?, ?, ?)`),
			tenantID, g.id, actor, g.parent, g.name, g.kind, g.rev); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// The parent folder changed (a direct child left).
	s.bumpRev(ctx, s.DB, tenantID, topParent)
	return nil
}

// ListSubtreeFiles returns every file node in the subtree rooted at rootID
// (the root itself included when it is a file), each with its WrappedCEK, so
// a caller can reclaim the sealed object-store blobs before a recursive
// DeleteNode removes the rows. Folders carry no blob and are only walked.
func (s *Store) ListSubtreeFiles(ctx context.Context, tenantID, rootID string) ([]*Node, error) {
	root, err := s.GetNode(ctx, tenantID, rootID)
	if err != nil {
		return nil, err
	}
	var files []*Node
	if root.Kind == NodeFile {
		files = append(files, root)
	}
	// Breadth-first over folders; files have no children so are never queued.
	for queue := []string{rootID}; len(queue) > 0; {
		cur := queue[0]
		queue = queue[1:]
		kids, err := s.ListChildren(ctx, tenantID, cur)
		if err != nil {
			return nil, err
		}
		for _, k := range kids {
			if k.Kind == NodeFile {
				files = append(files, k)
			} else {
				queue = append(queue, k.ID)
			}
		}
	}
	return files, nil
}

// ListTenantFiles returns every file node of a tenant (id + wrapped CEK),
// for bulk chunk cleanup during a tenant purge.
func (s *Store) ListTenantFiles(ctx context.Context, tenantID string) ([]*Node, error) {
	rows, err := s.DB.QueryContext(ctx, s.q(
		`SELECT id, tenant_id, parent_id, kind, name, name_hmac, mime_hint, plain_size,
		        wrapped_cek, manifest_ref, merkle_root, acl_override, created_at, updated_at, rev
		 FROM nodes WHERE tenant_id = ? AND kind = 'file'`), tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Node
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// DeleteTenant removes a tenant row; nodes, members, grants and link
// requests cascade via their foreign keys. Audit rows are append-only
// and deliberately survive (the purge itself is audited).
func (s *Store) DeleteTenant(ctx context.Context, tenantID string) error {
	res, err := s.DB.ExecContext(ctx, s.q(`DELETE FROM tenants WHERE id = ?`), tenantID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// MoveNode reparents a node under newParentID ("" = the tenant root). The
// name HMAC is over the name only, so the per-parent unique-name index
// enforces name collisions in the destination (returned as ErrConflict); a
// folder cannot be moved into itself or one of its own descendants. actor
// is recorded on the change feed.
func (s *Store) MoveNode(ctx context.Context, tenantID, id, newParentID, actor string) error {
	n, err := s.GetNode(ctx, tenantID, id)
	if err != nil {
		return err
	}
	cur := ""
	if n.ParentID.Valid {
		cur = n.ParentID.String
	}
	if cur == newParentID {
		return nil // already there
	}
	if newParentID != "" {
		parent, err := s.GetNode(ctx, tenantID, newParentID)
		if err != nil {
			return err
		}
		if parent.Kind != NodeFolder {
			return fmt.Errorf("%w: target is not a folder", ErrInvalidInput)
		}
		if n.Kind == NodeFolder {
			inside, derr := s.IsDescendantOrSelf(ctx, tenantID, id, newParentID)
			if derr != nil {
				return derr
			}
			if inside {
				return fmt.Errorf("%w: cannot move a folder into itself", ErrInvalidInput)
			}
		}
	}
	res, err := s.DB.ExecContext(ctx, s.q(
		`UPDATE nodes SET parent_id = ?, updated_at = ?, rev = rev + 1 WHERE tenant_id = ? AND id = ?`),
		nullableString(newParentID), Now(), tenantID, id)
	if err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return err
	}
	if aff, _ := res.RowsAffected(); aff == 0 {
		return ErrNotFound
	}
	s.recordChange(ctx, s.DB, tenantID, id, "move", actor, newParentID, n.Name, string(n.Kind), n.Rev+1)
	// Both folders changed: one lost a direct child, one gained it.
	s.bumpRev(ctx, s.DB, tenantID, cur)
	s.bumpRev(ctx, s.DB, tenantID, newParentID)
	return nil
}

// TenantUsageBytes returns the total plaintext bytes stored by a tenant
// (the sum of file sizes; folders are 0). Used for quota enforcement.
func (s *Store) TenantUsageBytes(ctx context.Context, tenantID string) (int64, error) {
	row := s.DB.QueryRowContext(ctx, s.q(
		`SELECT COALESCE(SUM(plain_size), 0) FROM nodes WHERE tenant_id = ? AND kind = ?`),
		tenantID, string(NodeFile))
	var total int64
	if err := row.Scan(&total); err != nil {
		return 0, err
	}
	return total, nil
}

// SetTenantEscrowWrap persists the escrow wrap of a tenant's MEK under
// MEK_org (base64), used only in escrowed mode.
func (s *Store) SetTenantEscrowWrap(ctx context.Context, tenantID, wrap string) error {
	res, err := s.DB.ExecContext(ctx, s.q(
		`UPDATE tenants SET escrow_wrap = ? WHERE id = ?`), wrap, tenantID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// TenantEscrowWrap returns the tenant's escrow wrap (base64), or "".
func (s *Store) TenantEscrowWrap(ctx context.Context, tenantID string) (string, error) {
	row := s.DB.QueryRowContext(ctx, s.q(
		`SELECT COALESCE(escrow_wrap, '') FROM tenants WHERE id = ?`), tenantID)
	var w string
	if err := row.Scan(&w); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", err
	}
	return w, nil
}

// AuditRow is one append-only security event for a tenant.
type AuditRow struct {
	Seq      int64
	TenantID string
	Event    string
	Actor    string
	Detail   string
	At       time.Time
}

// AppendAudit records a security event (escrow-wrap, recovery) for a
// tenant. Append-only; disclosed to the tenant.
func (s *Store) AppendAudit(ctx context.Context, tenantID, event, actor, detail string) error {
	_, err := s.DB.ExecContext(ctx, s.q(
		`INSERT INTO audit(tenant_id, event, actor, detail) VALUES (?, ?, ?, ?)`),
		tenantID, event, actor, detail)
	return err
}

// LatestAudit returns a tenant's audit rows of one event, newest first.
func (s *Store) LatestAudit(ctx context.Context, tenantID, event string, limit int) ([]AuditRow, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.DB.QueryContext(ctx, s.q(
		`SELECT seq, tenant_id, event, actor, detail, at FROM audit
		 WHERE tenant_id = ? AND event = ? ORDER BY seq DESC LIMIT ?`),
		tenantID, event, limit)
	if err != nil {
		return nil, err
	}
	return scanAudit(rows)
}

// ListAudit returns a tenant's audit events after sinceSeq (0 = all).
func (s *Store) ListAudit(ctx context.Context, tenantID string, sinceSeq int64, limit int) ([]AuditRow, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.DB.QueryContext(ctx, s.q(
		`SELECT seq, tenant_id, event, actor, detail, at FROM audit
		 WHERE tenant_id = ? AND seq > ? ORDER BY seq ASC LIMIT ?`),
		tenantID, sinceSeq, limit)
	if err != nil {
		return nil, err
	}
	return scanAudit(rows)
}

func scanAudit(rows *sql.Rows) ([]AuditRow, error) {
	defer rows.Close()
	var out []AuditRow
	for rows.Next() {
		var a AuditRow
		if err := rows.Scan(&a.Seq, &a.TenantID, &a.Event, &a.Actor, &a.Detail, &a.At); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SetNodeACL sets (or clears, when roles is nil) a folder's ACL
// override: the set of enterprise roles permitted at and below it,
// narrowing the inherited tenant ACL (SharePoint-style). Only folders
// carry overrides.
func (s *Store) SetNodeACL(ctx context.Context, tenantID, nodeID string, roles []string) error {
	n, err := s.GetNode(ctx, tenantID, nodeID)
	if err != nil {
		return err
	}
	if n.Kind != NodeFolder {
		return fmt.Errorf("%w: ACL overrides apply to folders only", ErrInvalidInput)
	}
	var blob any
	if len(roles) > 0 {
		b, merr := json.Marshal(map[string][]string{"roles": roles})
		if merr != nil {
			return merr
		}
		blob = b
	}
	_, err = s.DB.ExecContext(ctx, s.q(
		`UPDATE nodes SET acl_override = ? WHERE tenant_id = ? AND id = ?`),
		blob, tenantID, nodeID)
	return err
}

// EffectiveACL returns the permitted-role set governing nodeID: the
// override of the nearest ancestor (or nodeID itself) that carries one,
// walking up to the root. Returns nil when no override is in the path
// (the tenant ACL is inherited unchanged). Empty nodeID (a root-level
// operation) inherits.
func (s *Store) EffectiveACL(ctx context.Context, tenantID, nodeID string) ([]string, error) {
	cur := nodeID
	for depth := 0; cur != "" && depth < 4096; depth++ {
		row := s.DB.QueryRowContext(ctx, s.q(
			`SELECT parent_id, acl_override FROM nodes WHERE tenant_id = ? AND id = ?`),
			tenantID, cur)
		var parent sql.NullString
		var acl []byte
		if err := row.Scan(&parent, &acl); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil
			}
			return nil, err
		}
		if len(acl) > 0 {
			var doc struct {
				Roles []string `json:"roles"`
			}
			if err := json.Unmarshal(acl, &doc); err != nil {
				return nil, fmt.Errorf("parse acl_override on %s: %w", cur, err)
			}
			return doc.Roles, nil
		}
		if !parent.Valid {
			return nil, nil
		}
		cur = parent.String
	}
	return nil, nil
}

// IsDescendantOrSelf reports whether nodeID equals ancestorID or lies in
// its subtree, by walking the parent chain upward. Used to confine
// AppGrant principals to their granted node's subtree.
func (s *Store) IsDescendantOrSelf(ctx context.Context, tenantID, ancestorID, nodeID string) (bool, error) {
	if ancestorID == "" || nodeID == "" {
		return false, nil
	}
	cur := nodeID
	for depth := 0; depth < 4096; depth++ {
		if cur == ancestorID {
			return true, nil
		}
		row := s.DB.QueryRowContext(ctx, s.q(
			`SELECT parent_id FROM nodes WHERE tenant_id = ? AND id = ?`),
			tenantID, cur)
		var parent sql.NullString
		if err := row.Scan(&parent); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return false, nil
			}
			return false, err
		}
		if !parent.Valid {
			return false, nil
		}
		cur = parent.String
	}
	return false, fmt.Errorf("node tree too deep at %s", nodeID)
}

// ChangeRow is one entry in the change feed.
type ChangeRow struct {
	Seq      int64
	TenantID string
	NodeID   string
	Op       string
	Actor    string
	At       time.Time
	// D5: captured at write time so a subscriber can update its index from
	// the row alone, and so a delete still says where the node was.
	ParentID string
	Name     string
	Kind     string
	Rev      int64
}

// recordChange appends one change row with the node facts of the moment.
func (s *Store) recordChange(ctx context.Context, exec interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, tenantID, nodeID, op, actor, parentID, name, kind string, rev int64) {
	_, _ = exec.ExecContext(ctx, s.q(
		`INSERT INTO changes(tenant_id, node_id, op, actor, parent_id, name, kind, rev)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`),
		tenantID, nodeID, op, actor, parentID, name, kind, rev)
}

// bumpRev increments a node's rev (a folder when a direct child is added,
// removed or moved in or out). A no-op for the tenant root ("").
func (s *Store) bumpRev(ctx context.Context, exec interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, tenantID, id string) {
	if id == "" {
		return
	}
	_, _ = exec.ExecContext(ctx, s.q(
		`UPDATE nodes SET rev = rev + 1 WHERE tenant_id = ? AND id = ?`), tenantID, id)
}

// ListChanges returns changes for a tenant strictly above sinceSeq (use
// 0 for "from the beginning") up to limit.
func (s *Store) ListChanges(ctx context.Context, tenantID string, sinceSeq int64, limit int) ([]ChangeRow, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.DB.QueryContext(ctx, s.q(
		`SELECT seq, tenant_id, node_id, op, actor, at, parent_id, name, kind, rev FROM changes
		 WHERE tenant_id = ? AND seq > ? ORDER BY seq ASC LIMIT ?`),
		tenantID, sinceSeq, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ChangeRow
	for rows.Next() {
		var c ChangeRow
		if err := rows.Scan(&c.Seq, &c.TenantID, &c.NodeID, &c.Op, &c.Actor, &c.At,
			&c.ParentID, &c.Name, &c.Kind, &c.Rev); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// scanRow is the small interface common to *sql.Row and *sql.Rows.
type scanRow interface {
	Scan(dest ...any) error
}

func scanNode(r scanRow) (*Node, error) {
	var (
		n           Node
		parent      sql.NullString
		mimeHint    string
		wrappedCEK  []byte
		manifestRef sql.NullString
		merkleRoot  []byte
		aclOverride []byte
		kind        string
	)
	if err := r.Scan(&n.ID, &n.TenantID, &parent, &kind, &n.Name, &n.NameHMAC, &mimeHint,
		&n.PlainSize, &wrappedCEK, &manifestRef, &merkleRoot, &aclOverride,
		&n.CreatedAt, &n.UpdatedAt, &n.Rev); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	n.ParentID = parent
	n.Kind = NodeKind(kind)
	n.MimeHint = mimeHint
	n.WrappedCEK = wrappedCEK
	if manifestRef.Valid {
		n.ManifestRef = manifestRef.String
	}
	n.MerkleRoot = merkleRoot
	n.ACLOverride = aclOverride
	return &n, nil
}

func nullable(s sql.NullString) any {
	if !s.Valid {
		return nil
	}
	return s.String
}

func nullableString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nullableBytes(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique") || strings.Contains(msg, "duplicate")
}

// TenantMekRefRow is one tenant that holds a vault-backed MEK. Used by the
// operator re-keying sweep to enumerate what still needs to move.
type TenantMekRefRow struct {
	TenantID string
	MekRef   string
}

// ListTenantMekRefs returns every tenant with a vault MEK ref, oldest first.
// Tenants still on the instance MEK have no ref and are excluded — they hold
// nothing on a constellation to move. The key's owner is not returned: the
// owner's hashed namespace ref is already inside the handle, and the raw
// subject is deliberately not part of this surface.
func (s *Store) ListTenantMekRefs(ctx context.Context) ([]TenantMekRefRow, error) {
	rows, err := s.DB.QueryContext(ctx, s.q(
		`SELECT id, mek_ref FROM tenants
		  WHERE mek_ref IS NOT NULL AND mek_ref <> ''
		  ORDER BY created_at`))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TenantMekRefRow
	for rows.Next() {
		var h TenantMekRefRow
		if err := rows.Scan(&h.TenantID, &h.MekRef); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// TenantIsEmpty reports whether a tenant holds nothing its MEK protects:
// no nodes (files, folders, trashed or not) and no retained file versions.
func (s *Store) TenantIsEmpty(ctx context.Context, tenantID string) (bool, error) {
	var n int64
	if err := s.DB.QueryRowContext(ctx, s.q(
		`SELECT (SELECT COUNT(*) FROM nodes WHERE tenant_id = ?) +
		        (SELECT COUNT(*) FROM file_versions WHERE tenant_id = ?)`),
		tenantID, tenantID).Scan(&n); err != nil {
		return false, err
	}
	return n == 0, nil
}

// NodeACL is one node's parent and its own ACL override. Has is set when
// the node carries an override; Roles is what EffectiveACL would return
// for it.
type NodeACL struct {
	Parent string
	Roles  []string
	Has    bool
}

// NodeACLTree returns every node of the tenant with its parent and ACL
// override, so the overrides can be applied to many nodes at once.
func (s *Store) NodeACLTree(ctx context.Context, tenantID string) (map[string]NodeACL, error) {
	rows, err := s.DB.QueryContext(ctx, s.q(
		`SELECT id, parent_id, acl_override FROM nodes WHERE tenant_id = ?`), tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]NodeACL{}
	for rows.Next() {
		var id string
		var parent sql.NullString
		var acl []byte
		if err := rows.Scan(&id, &parent, &acl); err != nil {
			return nil, err
		}
		e := NodeACL{Parent: parent.String}
		if len(acl) > 0 {
			var doc struct {
				Roles []string `json:"roles"`
			}
			if err := json.Unmarshal(acl, &doc); err != nil {
				return nil, fmt.Errorf("parse acl_override on %s: %w", id, err)
			}
			e.Roles, e.Has = doc.Roles, true
		}
		out[id] = e
	}
	return out, rows.Err()
}

// OverriddenFolders returns the ids of the tenant's folders that carry an
// ACL override, so a whole-subtree read can check each one it would cover.
func (s *Store) OverriddenFolders(ctx context.Context, tenantID string) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, s.q(
		`SELECT id FROM nodes WHERE tenant_id = ? AND acl_override IS NOT NULL`), tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// AuditEventSummary is one security event as the operator's summary shows
// it: when, and the first characters of the tenant it touched (no actor,
// no detail).
type AuditEventSummary struct {
	Event        string    `json:"event"`
	TenantPrefix string    `json:"tenant"`
	At           time.Time `json:"at"`
}

// AuditSummary returns every audit row of the named events across all
// tenants (oldest first), the number of distinct actors behind them, and
// the time of the oldest audit row of any kind (how far back the log goes).
func (s *Store) AuditSummary(ctx context.Context, events []string) ([]AuditEventSummary, int, time.Time, error) {
	var oldest time.Time
	var first any
	if err := s.DB.QueryRowContext(ctx, s.q(`SELECT MIN(at) FROM audit`)).Scan(&first); err != nil {
		return nil, 0, oldest, err
	}
	oldest = auditTime(first)
	if len(events) == 0 {
		return nil, 0, oldest, nil
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(events)), ",")
	args := make([]any, len(events))
	for i, e := range events {
		args[i] = e
	}
	rows, err := s.DB.QueryContext(ctx, s.q(
		`SELECT event, tenant_id, actor, at FROM audit WHERE event IN (`+ph+`) ORDER BY seq ASC`), args...)
	if err != nil {
		return nil, 0, oldest, err
	}
	defer rows.Close()
	var out []AuditEventSummary
	actors := map[string]bool{}
	for rows.Next() {
		var e AuditEventSummary
		var tenant, actor string
		if err := rows.Scan(&e.Event, &tenant, &actor, &e.At); err != nil {
			return nil, 0, oldest, err
		}
		if len(tenant) > 8 {
			tenant = tenant[:8]
		}
		e.TenantPrefix = tenant
		actors[actor] = true
		out = append(out, e)
	}
	return out, len(actors), oldest, rows.Err()
}

// auditTime reads a timestamp an aggregate returns: a time.Time on
// PostgreSQL, text on SQLite.
func auditTime(v any) time.Time {
	switch t := v.(type) {
	case time.Time:
		return t
	case []byte:
		return auditTime(string(t))
	case string:
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05"} {
			if p, err := time.Parse(layout, t); err == nil {
				return p
			}
		}
	}
	return time.Time{}
}

// SampleWrappedCEKs returns up to limit of a tenant's wrapped file keys, the
// oldest first: what a loaded tenant key is tested on. Revisions are sampled
// when no current file has one.
func (s *Store) SampleWrappedCEKs(ctx context.Context, tenantID string, limit int) ([][]byte, error) {
	for _, q := range []string{
		`SELECT wrapped_cek FROM nodes WHERE tenant_id = ? AND wrapped_cek IS NOT NULL ORDER BY created_at, id LIMIT ?`,
		`SELECT wrapped_cek FROM file_versions WHERE tenant_id = ? AND wrapped_cek IS NOT NULL ORDER BY node_id, rev LIMIT ?`,
	} {
		out, err := s.sampleCEKs(ctx, q, tenantID, limit)
		if err != nil || len(out) > 0 {
			return out, err
		}
	}
	return nil, nil
}

func (s *Store) sampleCEKs(ctx context.Context, q, tenantID string, limit int) ([][]byte, error) {
	rows, err := s.DB.QueryContext(ctx, s.q(q), tenantID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var w []byte
		if err := rows.Scan(&w); err != nil {
			return nil, err
		}
		if len(w) > 0 {
			out = append(out, w)
		}
	}
	return out, rows.Err()
}
