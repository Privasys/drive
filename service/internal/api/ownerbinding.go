package api

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/Privasys/drive/service/internal/store"
)

// The owner binding: once Drive signs people in with subjects of its own, it
// no longer sees the account a person's key is owned by (keyowner.go). For a
// tenant with no recorded owner_account, set-up takes privasys.id's
// owner-binding statement instead: signed with a key in the IdP's JWKS, JOSE
// typ owner-binding+jwt, made out to this app alone, naming the person's
// subject at this app (app_sub) and the account behind it. Drive records the
// account as the tenant's owner_account, once. The statement is minted only
// for this call, never alongside a sign-in, and each is taken once.

// OwnerBindingType is the JOSE typ of the statement.
const OwnerBindingType = "owner-binding+jwt"

// ownerBindingPurpose is the statement's purpose claim.
const ownerBindingPurpose = "privasys-owner-binding/v1"

// OwnerBindingAudience is the audience a statement for this app carries.
func OwnerBindingAudience(appID string) string {
	return "privasys-owner-binding:app:" + strings.ToLower(strings.ReplaceAll(strings.TrimSpace(appID), "-", ""))
}

var jtiHex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ownerBindingError carries the status a refused statement answers with.
type ownerBindingError struct {
	status int
	msg    string
}

func (e *ownerBindingError) Error() string { return e.msg }

func bindingRefused(status int, msg string) error {
	return &ownerBindingError{status: status, msg: "owner_binding_refused: " + msg}
}

// takeOwnerBinding verifies statement for the signed-in subject and records
// its account as tenantID's owner account.
func (s *Server) takeOwnerBinding(ctx context.Context, tenantID, signedIn, statement string) error {
	if s.OwnerBindings == nil {
		return bindingRefused(http.StatusBadRequest, "this Drive takes no owner binding")
	}
	id, err := s.OwnerBindings.Verify(ctx, statement)
	if err != nil {
		return bindingRefused(http.StatusUnauthorized, "the statement is not one privasys.id made for this Drive")
	}
	c := id.Claims
	str := func(k string) string { v, _ := c[k].(string); return v }
	switch {
	case str("purpose") != ownerBindingPurpose:
		return bindingRefused(http.StatusUnauthorized, "not an owner binding")
	case id.Sub != "" || c["typ"] != nil:
		// A statement names no sub and carries no typ claim; anything with
		// either is a sign-in token or another statement.
		return bindingRefused(http.StatusUnauthorized, "not an owner binding")
	case signedIn == "" || str("app_sub") != signedIn:
		return bindingRefused(http.StatusForbidden, "the statement is for someone else")
	case !jtiHex32.MatchString(str("jti")):
		return bindingRefused(http.StatusUnauthorized, "the statement has no usable jti")
	}
	account := str("account")
	if account == "" || strings.Contains(account, ":") {
		return bindingRefused(http.StatusUnauthorized, "the statement names no account")
	}
	if cur, err := s.Store.OwnerAccountOf(ctx, tenantID); err != nil {
		return err
	} else if cur != "" && cur != account {
		return bindingRefused(http.StatusConflict, "this Drive is already owned by another account")
	}
	if err := s.Store.UseOwnerBinding(ctx, str("jti")); err != nil {
		if errors.Is(err, store.ErrOwnerBindingUsed) {
			return bindingRefused(http.StatusConflict, "the statement was already used")
		}
		return err
	}
	if err := s.Store.SetOwnerAccountOnce(ctx, tenantID, account); err != nil {
		if errors.Is(err, store.ErrOwnerAccountSet) {
			return bindingRefused(http.StatusConflict, "this Drive is already owned by another account")
		}
		return err
	}
	return nil
}

// ownerBindingStatus is the status a takeOwnerBinding error answers with.
func ownerBindingStatus(err error) int {
	var be *ownerBindingError
	if errors.As(err, &be) {
		return be.status
	}
	return http.StatusInternalServerError
}
