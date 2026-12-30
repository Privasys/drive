package api

// Renewal of a tenant's key: by the person's own client, or by the operator
// for one who stays away. A vault key ends 90 days after it was made and
// nothing extends it, so without this they would lose their files.
//
// It is the same key at the next handle, so nothing is re-wrapped and a copy
// the person exported still opens their files. Nothing about who may use the
// key changes: that takes the person's approval. The new generation carries
// the current one's policy, read from its vaults, and is used only when every
// vault confirms it. The grant admits the creation and decides nothing. The
// operator's renewal also stays on the vault group on record.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/Privasys/drive/service/internal/vaultmek"
)

var (
	errRenewalNotDue  = errors.New("the key is not due for renewal")
	errRenewalRunning = errors.New("a renewal of this key is already running")
)

// renewBeforeUpdateAfter is how old a key must be for a renewal before a
// platform update. After one, a person's key opens only once they have signed
// in and approved the new runtime, so it is given its full time just before.
// The age keeps a repeated call from making a new generation each time.
const renewBeforeUpdateAfter = 7 * 24 * time.Hour

// What the person reads in their history, and Drive's website shows.
const (
	renewedBeforeItEnded = "A key ends 90 days after it was made, and yours had not been renewed yet."
	renewedBeforeUpdate  = "This was done before a platform update, to give your key its full time."
)

// auditKeyRenewedByOperator is the entry the person finds in their history.
const auditKeyRenewedByOperator = "key_renewed_by_operator"

// renewTenantKey re-creates the tenant's key at its next generation and moves
// the tenant onto it, when the key is older than dueAfter. byOperator says that
// the person is away: only a key that is due, and on the vault group on
// record, whatever group b names. lost are vaults the platform marks as gone
// for good: they are left out, on both sides. It returns the handles.
//
// One at a time per tenant, and from the key now on record: another sign-in
// may just have renewed it. Nobody waits for a renewal that is running (a
// vault may be down).
func (s *Server) renewTenantKey(ctx context.Context, tenantID string, b vaultmek.Bundle, lost []string, byOperator bool, dueAfter time.Duration) (from, to string, err error) {
	muAny, _ := s.rotateMu.LoadOrStore(tenantID, &sync.Mutex{})
	mu := muAny.(*sync.Mutex)
	if !mu.TryLock() {
		return "", "", errRenewalRunning
	}
	defer mu.Unlock()
	raw, err := s.Store.TenantMekRef(ctx, tenantID)
	if err != nil {
		return "", "", err
	}
	if raw == "" {
		return "", "", errors.New("the tenant has no key of its own")
	}
	ref, err := vaultmek.ParseRef(raw)
	if err != nil {
		return "", "", err
	}
	stay, gone := vaultmek.Leaving(ref.Endpoints, lost)
	b.Endpoints, _ = vaultmek.Leaving(b.Endpoints, lost)
	moved := !byOperator && (ref.MrenclaveHex != b.MrenclaveHex || !sameEndpointSet(stay, b.Endpoints))
	due := olderThan(ref, dueAfter)
	if !due && !moved {
		if !byOperator {
			s.noteRotation(tenantID, nil)
		}
		return ref.Handle, "", errRenewalNotDue
	}

	src, _, err := vaultmek.WithoutLost(ref, gone)
	if err != nil {
		s.noteRotation(tenantID, err)
		return ref.Handle, "", err
	}
	if byOperator {
		b = onItsGroup(src, b.Grant, b.AttToken)
	}
	newRef, err := s.newGeneration(ctx, tenantID, ref, src, b)
	var refused error
	if moved && due && vaultmek.GroupRefused(err) {
		// A key that is due does not wait for this to be settled: it is
		// renewed where it is, and the operator's list says why.
		refused = err
		newRef, err = s.newGeneration(ctx, tenantID, ref, src, onItsGroup(src, b.Grant, b.AttToken))
		if err != nil {
			err = fmt.Errorf("%w; and on its own group: %w", refused, err)
		}
	}
	if err == nil {
		// If this fails the new generation is on the vaults and the old one
		// stays on record and valid; the next renewal deals with it.
		_, err = s.changeKeyRecord(ctx, tenantID, ref.Handle, func(r *vaultmek.Ref) error {
			if r.PolicyVersion != ref.PolicyVersion || !bytes.Equal(r.Policy, ref.Policy) {
				return errors.New("the key's policy changed during the renewal")
			}
			*r = newRef
			return nil
		})
	}
	s.noteRotation(tenantID, err)
	if err != nil {
		return ref.Handle, "", err
	}
	if refused != nil {
		log.Printf("tenantkey: %s renewed on its own group: %v", ref.Handle, refused)
		s.noteRotation(tenantID, refused)
	}
	return ref.Handle, newRef.Handle, nil
}

// onItsGroup is a bundle for the vault group that ref is on.
func onItsGroup(ref vaultmek.Ref, grant, attToken string) vaultmek.Bundle {
	return vaultmek.Bundle{
		Grant: grant, AttToken: attToken,
		Endpoints: ref.Endpoints, MrenclaveHex: ref.MrenclaveHex, AttServer: ref.AttServer,
		Threshold: ref.Threshold, Audience: ref.Audience, Issuer: ref.Issuer,
	}
}

// newGeneration makes the next generation of ref and proves it: every vault
// gives its share back and holds the key's policy. src is ref on the vaults
// that are still there.
func (s *Server) newGeneration(ctx context.Context, tenantID string, ref, src vaultmek.Ref, b vaultmek.Bundle) (vaultmek.Ref, error) {
	// Held first, tested on the tenant's content.
	if _, err := s.loadTenantKey(ctx, tenantID, ref); err != nil {
		return vaultmek.Ref{}, fmt.Errorf("load the current key: %w", err)
	}
	b.CarryFrom = &src
	newRef, err := s.MEKs.Regenerate(ctx, ref, b)
	if err != nil {
		return vaultmek.Ref{}, err
	}
	if _, err := s.MEKs.ReadVault(ctx, newRef); err != nil {
		return vaultmek.Ref{}, fmt.Errorf("read back the new generation: %w", err)
	}
	if err := s.samePolicy(ctx, src, newRef); err != nil {
		return vaultmek.Ref{}, err
	}
	return newRef, nil
}

// samePolicy checks that every vault of the new key holds, byte for byte and
// at the same version, the policy that every vault of the old one holds now.
func (s *Server) samePolicy(ctx context.Context, old, next vaultmek.Ref) error {
	pr, ok := s.MEKs.(policyRecorder)
	if !ok {
		return errors.New("the keys' policies cannot be read")
	}
	was, wasVersion, err := pr.ReadStoredPolicy(ctx, old)
	if err != nil {
		return fmt.Errorf("read the current key's policy: %w", err)
	}
	is, isVersion, err := pr.ReadStoredPolicy(ctx, next)
	if err != nil {
		return fmt.Errorf("read the new key's policy: %w", err)
	}
	if isVersion != wasVersion || !bytes.Equal(is, was) {
		return fmt.Errorf("the policy at %s is not the one of %s; the tenant stays on its key", next.Handle, old.Handle)
	}
	return nil
}

// tenantKeyRenewItem names a tenant and brings the grant for its new key, and
// at most which vaults are lost: Drive works out the handle, and the vaults are
// those on record.
type tenantKeyRenewItem struct {
	TenantID         string `json:"tenant_id"`
	Grant            string `json:"grant"`
	AttestationToken string `json:"attestation_token"`
	// LostEndpoints are vaults of the key that the platform marks as lost.
	LostEndpoints []string `json:"lost_endpoints"`
}

type tenantKeyRenewResult struct {
	TenantID string `json:"tenant_id"`
	Status   string `json:"status"` // renewed, not_due, running or failed
	From     string `json:"from,omitempty"`
	Handle   string `json:"handle,omitempty"`
	Error    string `json:"error,omitempty"`
}

// operatorRenewalTime bounds one tenant's renewal, whether or not the
// operator is still connected: cut short, it would leave a half-made
// generation behind.
const operatorRenewalTime = 3 * time.Minute

// handleTenantKeysRenew renews the named tenants' keys. They are independent:
// one that fails stays whole on the key it has.
func (s *Server) handleTenantKeysRenew(w http.ResponseWriter, r *http.Request, p *Principal) {
	if err := s.sweepAllowed(p); err != nil {
		httpError(w, http.StatusForbidden, err)
		return
	}
	var req struct {
		Items []tenantKeyRenewItem `json:"items"`
		// BeforePlatformUpdate also renews keys that are not due yet.
		BeforePlatformUpdate bool `json:"before_platform_update"`
	}
	// A field that is not one of these is refused, never silently ignored.
	dec := json.NewDecoder(io.LimitReader(r.Body, 16<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		httpError(w, http.StatusBadRequest, fmt.Errorf("an item takes tenant_id, grant, attestation_token and lost_endpoints only: %w", err))
		return
	}
	if len(req.Items) == 0 {
		httpError(w, http.StatusBadRequest, errors.New("items is required"))
		return
	}
	if s.MEKs == nil {
		httpError(w, http.StatusBadGateway, errors.New("no vault client available"))
		return
	}
	results := make([]tenantKeyRenewResult, 0, len(req.Items))
	renewed := 0
	for _, item := range req.Items {
		res := s.renewByOperator(r.Context(), item, p.Sub, req.BeforePlatformUpdate)
		if res.Status == "renewed" {
			renewed++
		}
		results = append(results, res)
	}
	writeJSON(w, http.StatusOK, map[string]any{"renewed": renewed, "results": results})
}

func (s *Server) renewByOperator(ctx context.Context, item tenantKeyRenewItem, actor string, beforeUpdate bool) tenantKeyRenewResult {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), operatorRenewalTime)
	defer cancel()
	out := tenantKeyRenewResult{TenantID: item.TenantID, Status: "failed"}
	if item.Grant == "" {
		out.Error = "grant is required"
		return out
	}
	dueAfter, why := mekRotateAfter, renewedBeforeItEnded
	if beforeUpdate {
		dueAfter, why = renewBeforeUpdateAfter, renewedBeforeUpdate
	}
	from, to, err := s.renewTenantKey(ctx, item.TenantID,
		vaultmek.Bundle{Grant: item.Grant, AttToken: item.AttestationToken}, item.LostEndpoints, true, dueAfter)
	out.From = from
	switch {
	case errors.Is(err, errRenewalNotDue):
		out.Status = "not_due"
		return out
	case errors.Is(err, errRenewalRunning):
		out.Status = "running"
		return out
	case err != nil:
		out.Error = err.Error()
		return out
	}
	out.Status, out.Handle = "renewed", to
	log.Printf("tenantkey: the operator renewed %s -> %s (before a platform update: %t)", from, to, beforeUpdate)
	if err := s.Store.AppendAudit(ctx, item.TenantID, auditKeyRenewedByOperator, actor, why); err != nil {
		out.Error = "renewed, but the entry in the person's history could not be written: " + err.Error()
	}
	s.notifyKeyRenewed(ctx, item.TenantID)
	return out
}
