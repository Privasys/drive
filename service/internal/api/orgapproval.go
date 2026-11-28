package api

import (
	"errors"
	"log"
	"net/http"

	"github.com/Privasys/drive/service/internal/config"
	"github.com/Privasys/drive/service/internal/vaultmek"
)

// The org key's owner approves a Drive upgrade for MEK_org, in their wallet.
//
// It is the same two-step approval as a tenant key's re-arm
// (ownerapproval.go): the first call answers 409 owner_approval_required
// with the approval request, the operator sends it to privasys.id's
// vault-approval begin with their own session and taps, then calls again
// with the approval token. That token, bound to this exact policy update,
// is the only authority Drive presents to the vaults; the caller's bearer
// never goes to them.

// orgApprovalRequest is approvalRequest worded for the organisation's key.
func orgApprovalRequest(handle, audience string, plan *vaultmek.TeesApprovalV2) map[string]any {
	in := approvalRequest(handle, audience, plan)
	in["context"] = map[string]any{
		"app_name": "Privasys Drive",
		"key_type": "Your organisation's Drive key",
		"source":   "Privasys Drive was updated; approve the new version so this instance can keep opening your organisation's files.",
		"summary":  "Let Privasys Drive open your organisation's Drive key with its updated build.",
	}
	return in
}

// toolApproveOrgMEKMeasurement is the org key owner's measurement approval
// for MEK_org after an app upgrade: the TEE profile pinned on the org key no
// longer matches the running build, and only the key's owner may add the new
// one. The caller supplies a fresh key-creation grant, whose policy carries
// the app's current attested profile; Drive builds the update_policy_from
// from the org key's recorded policy and answers with what to approve, then
// sends the update with the approval token alone.
func (s *Server) toolApproveOrgMEKMeasurement(w http.ResponseWriter, r *http.Request, p *Principal) {
	if !p.IsUser() || p.Via != viaBearer {
		httpError(w, http.StatusForbidden, errors.New("a full bearer identity is required"))
		return
	}
	cfg := s.CurrentConfig()
	if cfg == nil || cfg.Mode != config.ModeEscrowed || cfg.OrgMEKRef == "" {
		httpError(w, http.StatusConflict, errors.New("not an escrowed instance (no org master key configured)"))
		return
	}
	v2p, ok := s.MEKs.(teesV2Provider)
	if !ok {
		httpError(w, http.StatusNotImplemented, errors.New("vault-held keys are not available on this instance"))
		return
	}
	var req struct {
		Grant            string `json:"grant"`
		AttestationToken string `json:"attestation_token,omitempty"`
		ApprovalToken    string `json:"approval_token,omitempty"`
	}
	if err := readJSON(r, &req); err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	if req.Grant == "" {
		httpError(w, http.StatusBadRequest, errors.New("grant is required (it carries the current attested profile)"))
		return
	}
	orgRef := cfg.OrgMEKRef
	ref, err := vaultmek.ParseRef(orgRef)
	if err != nil {
		httpError(w, http.StatusInternalServerError, err)
		return
	}
	if req.AttestationToken != "" {
		ref.AttToken = req.AttestationToken
	}
	plan, err := v2p.PrepareTeesApprovalV2(r.Context(), ref, req.Grant)
	if errors.Is(err, vaultmek.ErrRestageNeeded) {
		httpError(w, http.StatusConflict, errors.New(
			"restage_needed: the org key's policy is not on record, so its measurement cannot be approved; provision a new org key"))
		return
	}
	if err != nil {
		log.Printf("org-key: measurement approval refused: %v", err)
		httpError(w, http.StatusBadGateway, err)
		return
	}
	if plan == nil {
		httpError(w, http.StatusConflict, errors.New(
			"move_needed: the org key takes no bound approvals; provision a new org key"))
		return
	}
	if !cfg.AcceptApprovalTokens {
		httpError(w, http.StatusConflict, errors.New(
			"approval_not_accepted_yet: Drive does not accept key approvals yet"))
		return
	}
	if req.ApprovalToken == "" {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":    "owner_approval_required: approve the Privasys Drive key update in your Privasys Wallet, then call again with the approval token",
			"approval": orgApprovalRequest(ref.Handle, ref.Audience, plan),
		})
		return
	}
	if !isApprovalToken(req.ApprovalToken) {
		httpError(w, http.StatusBadRequest, errors.New(
			"approval_token must be a vault-approval token (bound to the operation)"))
		return
	}
	if err := v2p.RefreshTeesV2(r.Context(), ref, plan, req.ApprovalToken); err != nil {
		httpError(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "approved", "handle": ref.Handle,
		"policy_recorded": s.recordOrgKeyPolicy(r, orgRef, ref),
	})
}

// recordOrgKeyPolicy stores on org_mek_ref the policy the org key's vaults
// now hold, read back as the enclave, so the next approval binds the right
// policy. It writes only onto the ref that was read: a configure in between
// wins. A failure is logged and reported; the next approval then answers
// 502 until the record is right, never a guess.
func (s *Server) recordOrgKeyPolicy(r *http.Request, orgRef string, ref vaultmek.Ref) bool {
	pr, ok := s.MEKs.(policyRecorder)
	if !ok {
		return false
	}
	pol, ver, err := pr.ReadStoredPolicy(r.Context(), ref)
	if err != nil {
		log.Printf("org-key: the policy of %s could not be recorded: %v", ref.Handle, err)
		return false
	}
	cur := s.CurrentConfig()
	if cur == nil || cur.OrgMEKRef != orgRef {
		log.Printf("org-key: org_mek_ref changed during the approval; its policy is not recorded")
		return false
	}
	stored, err := vaultmek.ParseRef(orgRef)
	if err != nil {
		return false
	}
	stored.Policy, stored.PolicyVersion = pol, ver
	c := *cur
	c.OrgMEKRef = vaultmek.RefJSON(stored)
	if err := s.SetConfig(&c); err != nil {
		log.Printf("org-key: recording the policy of %s failed: %v", ref.Handle, err)
		return false
	}
	return true
}
