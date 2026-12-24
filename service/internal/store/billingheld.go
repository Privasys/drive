package store

import (
	"context"
	"time"
)

// Billing grants a link holds (link funding, linkfunding.go).
//
// A link's billing grant is a sharer's standing payment authorisation, and
// it must be withdrawn whenever the link ends, however it ends: deleted by
// its sharer, by an operator purge, with its node or its tenant, at its
// expiry, or replaced by a new grant. Link rows go with their node and
// tenant (ON DELETE CASCADE), so the grant is held here, apart from them,
// until it has been withdrawn at the platform. The sweep withdraws any held
// grant whose link no longer carries it, and keeps trying until the
// platform confirms, across restarts.

func (s *Store) migrateBillingHeld(ctx context.Context) error {
	_, err := s.DB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS billing_held (
		grant_id TEXT PRIMARY KEY,
		tenant_id TEXT NOT NULL,
		link_id TEXT NOT NULL,
		held_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		attempts INTEGER NOT NULL DEFAULT 0,
		last_error TEXT NOT NULL DEFAULT ''
	)`)
	return err
}

// HeldGrant is one billing grant Drive must withdraw once its link no longer
// carries it.
type HeldGrant struct {
	GrantID, TenantID, LinkID string
	HeldAt                    time.Time
	Attempts                  int
}

// HoldBillingGrant records that link carries grantID. Idempotent.
func (s *Store) HoldBillingGrant(ctx context.Context, tenantID, linkID, grantID string) error {
	_, err := s.DB.ExecContext(ctx, s.q(
		`INSERT INTO billing_held (grant_id, tenant_id, link_id) VALUES (?, ?, ?)
		 ON CONFLICT (grant_id) DO NOTHING`), grantID, tenantID, linkID)
	return err
}

// ListHeldBillingGrants returns every grant still held, oldest first.
func (s *Store) ListHeldBillingGrants(ctx context.Context) ([]HeldGrant, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT grant_id, tenant_id, link_id, held_at, attempts FROM billing_held ORDER BY held_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HeldGrant
	for rows.Next() {
		var h HeldGrant
		if err := rows.Scan(&h.GrantID, &h.TenantID, &h.LinkID, &h.HeldAt, &h.Attempts); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// ReleaseBillingGrant forgets a grant the platform confirmed withdrawn.
func (s *Store) ReleaseBillingGrant(ctx context.Context, grantID string) error {
	_, err := s.DB.ExecContext(ctx, s.q(`DELETE FROM billing_held WHERE grant_id = ?`), grantID)
	return err
}

// NoteBillingWithdrawFailed records a failed withdrawal, to be tried again.
func (s *Store) NoteBillingWithdrawFailed(ctx context.Context, grantID, reason string) error {
	if len(reason) > 300 {
		reason = reason[:300]
	}
	_, err := s.DB.ExecContext(ctx, s.q(
		`UPDATE billing_held SET attempts = attempts + 1, last_error = ? WHERE grant_id = ?`), reason, grantID)
	return err
}
