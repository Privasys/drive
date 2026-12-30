package store

import "context"

// InstanceCounts is how much the instance holds, as totals.
type InstanceCounts struct {
	Tenants         int64 `json:"tenants"`
	WithVaultKey    int64 `json:"tenants_with_vault_key"`
	WithFiles       int64 `json:"tenants_with_files"`
	Files           int64 `json:"files"`
	Bytes           int64 `json:"bytes"`
	WithoutKeyFiles int64 `json:"files_under_instance_key"`
}

// InstanceCounts totals tenants, files and current file sizes.
func (s *Store) InstanceCounts(ctx context.Context) (InstanceCounts, error) {
	var c InstanceCounts
	err := s.DB.QueryRowContext(ctx, `
		SELECT (SELECT COUNT(*) FROM tenants),
		       (SELECT COUNT(*) FROM tenants WHERE COALESCE(mek_ref, '') <> ''),
		       (SELECT COUNT(DISTINCT tenant_id) FROM nodes WHERE kind = 'file'),
		       (SELECT COUNT(*) FROM nodes WHERE kind = 'file'),
		       (SELECT COALESCE(SUM(plain_size), 0) FROM nodes WHERE kind = 'file'),
		       (SELECT COUNT(*) FROM nodes n JOIN tenants t ON t.id = n.tenant_id
		         WHERE n.kind = 'file' AND COALESCE(t.mek_ref, '') = '')`).
		Scan(&c.Tenants, &c.WithVaultKey, &c.WithFiles, &c.Files, &c.Bytes, &c.WithoutKeyFiles)
	return c, err
}
