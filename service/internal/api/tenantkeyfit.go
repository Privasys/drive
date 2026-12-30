package api

import (
	"context"
	"fmt"

	"github.com/Privasys/drive/service/internal/crypto"
	"github.com/Privasys/drive/service/internal/vaultmek"
)

// keySamples is how many of a tenant's file keys a loaded tenant key is tried
// on. It has to open ONE of them, not all: a single damaged row must not lock
// a person out, and a wrong key opens none.
const keySamples = 32

// loadTenantKey loads the key a tenant uses now, and takes it only when it
// opens something the tenant already has. A tenant with no file yet has
// nothing to test it on; its key was read back when it was made. The samples
// are read only when the key comes from the vaults, not on every request.
func (s *Server) loadTenantKey(ctx context.Context, tenantID string, ref vaultmek.Ref) ([]byte, error) {
	var samples [][]byte
	var serr error
	sampled := false
	mek, err := s.MEKs.LoadFitting(ctx, ref, func(mek []byte) bool {
		if !sampled {
			samples, serr = s.Store.SampleWrappedCEKs(ctx, tenantID, keySamples)
			sampled = true
		}
		if serr != nil {
			return false
		}
		if len(samples) == 0 {
			return true
		}
		dek, derr := crypto.DeriveDEK(mek, tenantID)
		if derr != nil {
			return false
		}
		for _, w := range samples {
			if _, uerr := crypto.UnwrapKey(dek, w); uerr == nil {
				return true
			}
		}
		return false
	})
	if err != nil && serr != nil {
		return nil, fmt.Errorf("read what the tenant's key is tested on: %w", serr)
	}
	return mek, err
}
