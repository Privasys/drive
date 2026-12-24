package store

import (
	"context"
	"errors"
	"strings"
)

// Owner-binding statements Drive has taken (api/ownerbinding.go): each is
// used once, so a copied statement cannot be presented again.

func (s *Store) migrateOwnerBindings(ctx context.Context) error {
	_, err := s.DB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS owner_bindings_used (
		jti TEXT PRIMARY KEY,
		used_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`)
	return err
}

// ErrOwnerBindingUsed refuses a statement presented a second time.
var ErrOwnerBindingUsed = errors.New("store: this owner-binding statement was already used")

// UseOwnerBinding records jti as used, or refuses one already used.
func (s *Store) UseOwnerBinding(ctx context.Context, jti string) error {
	_, err := s.DB.ExecContext(ctx, s.q(`INSERT INTO owner_bindings_used (jti) VALUES (?)`), jti)
	if err != nil {
		low := strings.ToLower(err.Error())
		if strings.Contains(low, "unique") || strings.Contains(low, "duplicate") || strings.Contains(low, "primary key") {
			return ErrOwnerBindingUsed
		}
		return err
	}
	return nil
}
