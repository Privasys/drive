package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"
)

// A tenant key is wrapped only under an organisation key all its vaults agree
// on, and a stored wrap is opened only with the key that fits it.
func TestTheOrganisationKeyIsTestedBeforeUse(t *testing.T) {
	ctx := context.Background()
	f := newOrgMEKs(nil, nil)
	_, srv := orgEscrowedServer(t, f, false)
	right := append([]byte(nil), f.mek...)

	f.vaultErr = errors.New("v3 differs")
	if err := srv.escrowWrapTenant(ctx, "t", bytes.Repeat([]byte{1}, 32), "a"); !errors.Is(err, f.vaultErr) {
		t.Fatalf("wrapped under a key the vaults do not agree on: %v", err)
	}
	f.vaultErr = nil

	wrong := sha256.Sum256([]byte("another"))
	f.mek = wrong[:]
	if _, err := srv.loadOrgMEK(ctx, func(k []byte) bool { return bytes.Equal(k, right) }); err == nil {
		t.Fatal("a key that opens nothing was used")
	}
}
