package vaultmek

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	vsdk "github.com/Privasys/enclave-vaults-client/go/vault"
)

// PrincipalMismatch reports whether a Load/Unwrap error is the vault
// refusing the caller's TEE identity against policy.principals — the
// signature of a measurement change the data owner has not yet
// approved (an app-image or enclave-os upgrade). Distinct from a
// transport or verification failure, which approval cannot fix.
func PrincipalMismatch(err error) bool {
	return err != nil && strings.Contains(err.Error(), "caller is not in policy.principals")
}

// TeesFromGrant extracts the TEE principal set from a key-creation
// grant. The grant is the IdP-signed JWT the control plane mints for
// the data owner; its payload carries the full key policy — including
// the tees profile for the app's CURRENT attested measurement. The
// signature is NOT verified here: the extracted tees only ever reach the
// vaults inside an update_policy_from the key owner approved in their
// wallet, bound to that exact policy, so a forged grant grants nothing the
// owner did not see and approve.
func TeesFromGrant(grant string) ([]vsdk.Principal, error) {
	parts := strings.Split(grant, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("vaultmek: grant is not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("vaultmek: decode grant payload: %w", err)
	}
	var claims struct {
		Policy vsdk.KeyPolicy `json:"policy"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("vaultmek: parse grant policy: %w", err)
	}
	if len(claims.Policy.Principals.Tees) == 0 {
		return nil, fmt.Errorf("vaultmek: grant policy carries no TEE principals")
	}
	return claims.Policy.Principals.Tees, nil
}
