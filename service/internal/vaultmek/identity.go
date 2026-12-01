package vaultmek

import (
	"context"
	"strings"

	"enclave-os-mini/clients/go/ratls"
)

// ManagerMinter is this app's manager-held RA-TLS v2 client identity. The
// measured manager is the platform's sole identity minter and keeps the
// identity key: it makes the app's vault connections with it (Connect) and
// quotes it for control-plane calls (header flow). The app never holds the
// key, so only the manager can make a certificate for it, and a certificate
// it stamps with this app's id (OID 4.1) is trustworthy by construction; the
// vault authorises the app by that id.
type ManagerMinter struct {
	id *ratls.EgressIdentity
}

// NewManagerMinter builds a minter for the in-TD manager. managerURL may be
// the manager base URL or the legacy mint endpoint
// (.../api/v1/vault-identity); token is the per-app mint token the launcher
// injected.
func NewManagerMinter(managerURL, token string) *ManagerMinter {
	return &ManagerMinter{id: ratls.NewEgressIdentity(managerBase(managerURL), token)}
}

// managerBase strips the legacy mint path so an environment still pointing
// at .../api/v1/vault-identity reaches the manager's identity endpoints.
func managerBase(managerURL string) string {
	return strings.TrimSuffix(strings.TrimSuffix(managerURL, "/"), "/api/v1/vault-identity")
}

// Connect returns the vault client's dial: the manager makes the connection
// with this app's identity and quotes it when the vault requires client
// evidence (EgressIdentity.ConnectCompat; the old flow only on a host before
// Enclave OS Virtual tdx-v0.2.157).
func (m *ManagerMinter) Connect() func(host string, port int, opts *ratls.Options) (*ratls.Client, error) {
	return m.id.ConnectCompat
}

// headerIdentity returns the identity leaf (DER) and a quote proving it for
// the given 32-byte challenge, the credential of the control plane's
// app-identity gate (the quote commits to the leaf key, the challenge and
// ratls.HeaderIdentityHctx).
func (m *ManagerMinter) headerIdentity(_ context.Context, challenge []byte) (der, quote []byte, err error) {
	return m.id.HeaderEvidence(challenge)
}
