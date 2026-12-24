package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/Privasys/drive/service/internal/config"
	"github.com/Privasys/drive/service/internal/vaultmek"
)

// A person's key lives under their own name at this app:
// apps.privasys.org/<app id>/data/<owner ref>/mek/v<N>, where the owner ref
// is the one the control plane derives from their subject when it issues the
// key grant. Drive keeps every tenant key there, and takes an existing key
// at such a handle only when the vaults name that same person, at the
// identity provider Drive trusts, as its owner.
//
// The subject compared is the account the key is owned by: the tenant's
// recorded owner_account (written once, by the re-key to Drive's own
// subjects or at provisioning), else the subject Drive verifies at sign-in,
// which is the account while Drive signs in with the shared platform client.
// The signed-in subject only selects the tenant.

// errOwnerAccountMissing refuses a key operation for a tenant with no
// recorded owner account once Drive is on its own subjects.
var errOwnerAccountMissing = errors.New("owner_account_missing: this Drive has no recorded key owner yet; nothing was changed")

// keyAccount is the account a personal tenant's key is owned by: its
// recorded owner_account, else signedIn (see above). Once Drive is on its
// own subjects (config own_subjects) there is no fallback: a signed-in
// subject is then Drive's own, and a key is never owned by one.
func (s *Server) keyAccount(ctx context.Context, tenantID, signedIn string) (string, error) {
	acct, err := s.Store.OwnerAccountOf(ctx, tenantID)
	if err != nil {
		return "", fmt.Errorf("the key owner of the tenant could not be read: %w", err)
	}
	if acct != "" {
		return acct, nil
	}
	if cfg := s.CurrentConfig(); cfg != nil && cfg.OwnSubjects {
		return "", errOwnerAccountMissing
	}
	if signedIn == "" {
		return "", errors.New("no key owner")
	}
	return signedIn, nil
}

// tenantKeyAccount is keyAccount for the operator's sweep: the recorded
// owner_account, else the tenant's sole owner.
func (s *Server) tenantKeyAccount(ctx context.Context, tenantID string) (string, error) {
	owner, err := s.Store.SoleOwnerOf(ctx, tenantID)
	if err != nil {
		return "", err
	}
	return s.keyAccount(ctx, tenantID, owner)
}

// dataOwnerRef is the owner segment of a person's key handles (the control
// plane's derivation).
func dataOwnerRef(sub string) string {
	h := sha256.Sum256([]byte(sub))
	return hex.EncodeToString(h[:])[:32]
}

var (
	errKeyHandleNotOwn = errors.New("handle_not_own: the key handle is not under your own name at this app")
	errKeyNotOwn       = errors.New("key_not_own: a key already exists at that handle and it is not yours; nothing was changed")
)

// keyOwnerIssuer is the identity provider a person's key owner must be at.
func (s *Server) keyOwnerIssuer() string {
	if s.KeyOwnerIssuer != "" {
		return s.KeyOwnerIssuer
	}
	return config.DefaultIssuer
}

// ownKeyHandle reports whether handle is a key handle of ownerRef at this app:
// exactly apps.privasys.org/<this app>/data/<ownerRef>/mek/v<N>, N >= 1.
func (s *Server) ownKeyHandle(handle, ownerRef string) bool {
	app := s.Platform.AppIDHex()
	if app == "" || ownerRef == "" {
		return false
	}
	prefix := "apps.privasys.org/" + app + "/data/" + ownerRef + "/mek/v"
	if !strings.HasPrefix(handle, prefix) {
		return false
	}
	gen := handle[len(prefix):]
	n, err := strconv.Atoi(gen)
	return err == nil && n >= 1 && strconv.Itoa(n) == gen
}

// storedKeyOwner is the part of a key's stored policy that names its owner.
type storedKeyOwner struct {
	Principals struct {
		Owner map[string]json.RawMessage `json:"owner"`
	} `json:"principals"`
	Providers []struct {
		Iss string `json:"iss"`
	} `json:"providers"`
}

// ownerIs reports whether the stored policy raw names exactly sub, at the
// identity provider iss, as the key's owner: an OIDC owner and nothing else,
// either in the legacy form (issuer iss, no provider) or at a provider whose
// iss is iss.
func ownerIs(raw json.RawMessage, sub, iss string) bool {
	if sub == "" || iss == "" {
		return false
	}
	var pol storedKeyOwner
	if json.Unmarshal(raw, &pol) != nil {
		return false
	}
	o := pol.Principals.Owner
	if len(o) != 1 || o["Oidc"] == nil {
		return false
	}
	var oidc struct {
		Issuer   string  `json:"issuer"`
		Sub      string  `json:"sub"`
		Provider *uint32 `json:"provider"`
	}
	if json.Unmarshal(o["Oidc"], &oidc) != nil || oidc.Sub != sub {
		return false
	}
	if oidc.Provider == nil {
		return oidc.Issuer == iss
	}
	i := int(*oidc.Provider)
	if i >= len(pol.Providers) || pol.Providers[i].Iss != iss {
		return false
	}
	return oidc.Issuer == "" || oidc.Issuer == iss
}

// existingKeyIsOwn checks, before Drive takes a key that was already at a
// handle, that the vaults name sub, at the identity provider Drive trusts,
// as its owner. It reads the stored policy as the enclave; anything it
// cannot read or match is refused.
func (s *Server) existingKeyIsOwn(ctx context.Context, ref vaultmek.Ref, sub string) error {
	pr, ok := s.MEKs.(policyRecorder)
	if !ok {
		return errKeyNotOwn
	}
	raw, _, err := pr.ReadStoredPolicy(ctx, ref)
	if err != nil {
		return fmt.Errorf("%w (its owner could not be read: %v)", errKeyNotOwn, err)
	}
	if !ownerIs(raw, sub, s.keyOwnerIssuer()) {
		return errKeyNotOwn
	}
	return nil
}

// keyAccountStatus is the status a keyAccount error answers with.
func keyAccountStatus(err error) int {
	if errors.Is(err, errOwnerAccountMissing) {
		return http.StatusConflict
	}
	return http.StatusInternalServerError
}
