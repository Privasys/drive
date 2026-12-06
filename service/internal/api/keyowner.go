package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Privasys/drive/service/internal/vaultmek"
)

// A person's key lives under their own name at this app:
// apps.privasys.org/<app id>/data/<owner ref>/mek/v<N>, where the owner ref
// is the one the control plane derives from their subject when it issues the
// key grant. Drive keeps every tenant key there, and takes an existing key
// at such a handle only when the vaults name that same person as its owner.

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

// existingKeyIsOwn checks, before Drive takes a key that was already at a
// handle, that the vaults name ownerRef's person as its owner. It reads the
// stored policy as the enclave; anything it cannot read or match is refused.
func (s *Server) existingKeyIsOwn(ctx context.Context, ref vaultmek.Ref, ownerRef string) error {
	pr, ok := s.MEKs.(policyRecorder)
	if !ok {
		return errKeyNotOwn
	}
	raw, _, err := pr.ReadStoredPolicy(ctx, ref)
	if err != nil {
		return fmt.Errorf("%w (its owner could not be read: %v)", errKeyNotOwn, err)
	}
	var pol struct {
		Principals struct {
			Owner struct {
				Oidc *struct {
					Sub string `json:"sub"`
				} `json:"Oidc"`
			} `json:"owner"`
		} `json:"principals"`
	}
	if json.Unmarshal(raw, &pol) != nil {
		return errKeyNotOwn
	}
	o := pol.Principals.Owner.Oidc
	if o == nil || o.Sub == "" || dataOwnerRef(o.Sub) != ownerRef {
		return errKeyNotOwn
	}
	return nil
}
