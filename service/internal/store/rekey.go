package store

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Re-keying the identifiers Drive holds.
//
// Drive knows people by the subject its sign-in gives. When Drive moves from
// the IdP's legacy shared mode (the account id) to its own per-app subjects,
// every place Drive stored a person's identifier has to move with it, or a
// holder signs in to an empty Drive. The operator gets the mapping from the
// IdP (subjects for Drive's client, one per account) and applies it here, in
// one transaction.
//
// The append-only audit log is left as it was: it records who did what at
// the time, and rewriting history is not what a re-key is for.
//
// The vaults keep owning each personal key by the account: the re-key
// records the old identifier, which is the account while Drive signs in with
// the shared client, as the tenant's owner_account, once, in the same
// transaction. Drive checks a key's owner against it from then on.
//
// A person's identifier from privasys.id never contains a colon (an account
// id, or a base64url pairwise subject). Values with one are Drive's own
// markers (app:, link:, recovery:, subject: and the like) and are neither
// listed nor mapped.

// subjectColumns lists every column holding a person's identifier, with the
// form it is stored in (a "subject:" prefix for user grants).
var subjectColumns = []struct {
	table, column, prefix string
}{
	{"members", "user_sub", ""},
	{"grants", "subject", "subject:"},
	// A share the person opened through their assistant (assistantshares.go).
	{"grants", "subject", "assistant-for:"},
	{"grants", "created_by", ""},
	// A grant a person made through their assistant (assistantshares.go).
	{"grants", "created_by", "subject:"},
	{"nodes", "created_by", ""},
	{"file_versions", "actor", ""},
	{"changes", "actor", ""},
	{"recoveries", "grantee_sub", ""},
	{"recoveries", "requested_by", ""},
	{"recovery_approvals", "approver_sub", ""},
	{"link_requests", "requester_sub", ""},
	{"link_requests", "decided_by", ""},
	{"link_requests", "form_sub", ""},
	{"access_events", "sub", ""},
}

// ListSubjects returns every distinct identifier Drive holds for a person
// (user grants without their prefix), for the operator to map.
func (s *Store) ListSubjects(ctx context.Context) ([]string, error) {
	seen := map[string]bool{}
	for _, c := range subjectColumns {
		rows, err := s.DB.QueryContext(ctx, s.q(`SELECT DISTINCT `+c.column+` FROM `+c.table+` WHERE `+c.column+` <> ''`))
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				rows.Close()
				return nil, err
			}
			if c.prefix != "" {
				if len(v) <= len(c.prefix) || v[:len(c.prefix)] != c.prefix {
					continue
				}
				v = v[len(c.prefix):]
			}
			if !personID(v) {
				continue
			}
			seen[v] = true
		}
		rows.Close()
	}
	out := make([]string, 0, len(seen))
	for v := range seen {
		out = append(out, v)
	}
	sort.Strings(out)
	return out, nil
}

// personID reports whether v can be a person's identifier (see above).
func personID(v string) bool {
	return v != "" && !strings.Contains(v, ":")
}

// RekeySubjects rewrites every identifier in mapping (old to new), in one
// transaction, and returns how many rows each column changed. The mapping
// must be complete and one-to-one: every identifier ListSubjects returns,
// exactly once, and nothing else; no two to one new identifier, and no new
// identifier Drive already holds or retired. Anything else is refused, and
// nothing changes.
func (s *Store) RekeySubjects(ctx context.Context, mapping map[string]string) (map[string]int64, error) {
	if len(mapping) == 0 {
		return nil, errors.New("empty mapping")
	}
	targets := map[string]bool{}
	for old, nu := range mapping {
		if old == "" || nu == "" || old == nu {
			return nil, errors.New("mapping entries must be non-empty and change something")
		}
		if !personID(old) || !personID(nu) {
			return nil, errors.New("mapping entries must be person identifiers (no colon)")
		}
		if targets[nu] {
			return nil, errors.New("two identifiers map to one")
		}
		targets[nu] = true
	}
	existing, err := s.ListSubjects(ctx)
	if err != nil {
		return nil, err
	}
	// Complete: every identifier Drive holds, and nothing it does not.
	held := make(map[string]bool, len(existing))
	missing := 0
	for _, e := range existing {
		held[e] = true
		if _, ok := mapping[e]; !ok {
			missing++
		}
	}
	if missing > 0 {
		return nil, fmt.Errorf("the mapping leaves out %d of the %d identifiers Drive holds", missing, len(existing))
	}
	extra := 0
	for old := range mapping {
		if !held[old] {
			extra++
		}
	}
	if extra > 0 {
		return nil, fmt.Errorf("the mapping names %d identifiers Drive does not hold", extra)
	}
	for nu := range targets {
		// A chain (a to b, b to c) would move a's records onto c.
		if _, isSource := mapping[nu]; isSource {
			return nil, errors.New("an identifier is both renamed and a new name: " + nu)
		}
	}
	for _, e := range existing {
		if targets[e] {
			return nil, errors.New("a new identifier is already in use: " + e)
		}
	}
	for nu := range targets {
		if s.SubjectRetired(ctx, nu) {
			return nil, errors.New("a new identifier was retired by an earlier re-key: " + nu)
		}
	}

	// Each personal tenant still without an owner account must have exactly
	// one owner, or the account recorded for it would depend on the order
	// the mapping is walked in.
	var odd int
	if err := s.DB.QueryRowContext(ctx, s.q(
		`SELECT COUNT(*) FROM tenants t
		 WHERE t.kind = ? AND (t.owner_account IS NULL OR t.owner_account = '')
		 AND (SELECT COUNT(*) FROM members m WHERE m.tenant_id = t.id AND m.role = ?) <> 1`),
		string(TenantUser), string(RoleOwner)).Scan(&odd); err != nil {
		return nil, err
	}
	if odd > 0 {
		return nil, fmt.Errorf("%d personal tenants do not have exactly one owner", odd)
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	counts := map[string]int64{}
	// Record the account behind each personal tenant before its owner
	// membership moves: written once, never changed by a later re-key.
	for old := range mapping {
		res, err := tx.ExecContext(ctx, s.q(
			`UPDATE tenants SET owner_account = ?
			 WHERE kind = ? AND (owner_account IS NULL OR owner_account = '')
			 AND id IN (SELECT tenant_id FROM members WHERE user_sub = ? AND role = ?)`),
			old, string(TenantUser), old, string(RoleOwner))
		if err != nil {
			return nil, err
		}
		n, _ := res.RowsAffected()
		counts["tenants.owner_account"] += n
	}
	for _, c := range subjectColumns {
		for old, nu := range mapping {
			res, err := tx.ExecContext(ctx,
				s.q(`UPDATE `+c.table+` SET `+c.column+` = ? WHERE `+c.column+` = ?`),
				c.prefix+nu, c.prefix+old)
			if err != nil {
				return nil, err
			}
			n, _ := res.RowsAffected()
			counts[c.table+"."+c.column] += n
		}
	}
	// Retire the old identifiers in the same transaction. A session opened
	// before the switch keeps asserting one; without this Drive would see a
	// stranger and give them an empty personal Drive, beside the real one
	// and colliding with its vault key.
	for old := range mapping {
		if _, err := tx.ExecContext(ctx,
			s.q(`INSERT INTO retired_subjects (sub) VALUES (?) ON CONFLICT (sub) DO NOTHING`), old); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return counts, nil
}

// SubjectRetired reports whether a re-key retired this identifier.
func (s *Store) SubjectRetired(ctx context.Context, sub string) bool {
	if sub == "" {
		return false
	}
	var one int
	return s.DB.QueryRowContext(ctx, s.q(`SELECT 1 FROM retired_subjects WHERE sub = ?`), sub).Scan(&one) == nil
}

// OwnerAccountOf returns the account recorded as the owner of a tenant's
// key, or "" when none is recorded yet.
func (s *Store) OwnerAccountOf(ctx context.Context, tenantID string) (string, error) {
	var v *string
	if err := s.DB.QueryRowContext(ctx, s.q(`SELECT owner_account FROM tenants WHERE id = ?`), tenantID).Scan(&v); err != nil {
		return "", err
	}
	if v == nil {
		return "", nil
	}
	return *v, nil
}

// ErrOwnerAccountSet refuses a different owner account for a tenant that
// already has one: it is written once.
var ErrOwnerAccountSet = errors.New("store: the tenant's owner account is already recorded and differs")

// SetOwnerAccountOnce records account as the tenant's owner account if none
// is recorded. Recording the same account again is a no-op; a different one
// is refused.
func (s *Store) SetOwnerAccountOnce(ctx context.Context, tenantID, account string) error {
	if !personID(account) {
		return errors.New("store: an owner account must be a person identifier")
	}
	if _, err := s.DB.ExecContext(ctx, s.q(
		`UPDATE tenants SET owner_account = ? WHERE id = ? AND (owner_account IS NULL OR owner_account = '')`),
		account, tenantID); err != nil {
		return err
	}
	cur, err := s.OwnerAccountOf(ctx, tenantID)
	if err != nil {
		return err
	}
	if cur != account {
		return ErrOwnerAccountSet
	}
	return nil
}
