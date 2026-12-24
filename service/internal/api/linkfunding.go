package api

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Privasys/drive/service/internal/attrbilling"
	"github.com/Privasys/drive/service/internal/grants"
)

// Who pays for a link's paid attributes, and how Drive learns of it.
//
// The platform charges the account of the session that authorised the
// payment, and takes only its own tokens, which Drive is never given. So a
// link is created first, unfunded: a link that asks for paid attributes
// refuses every visitor until it is funded. The sharer's browser then
// authorises the payment with the platform itself, as a standing billing
// grant bound to Drive's client and to this one link (link_ref, a digest of
// the link id), and hands Drive the grant's id.
//
// The id is a pointer, not proof. Drive reads the grant from the platform as
// itself (its attested app identity; the platform answers only for grants
// bound to Drive) and records it only when the grant is bound to Drive's
// client and to this link, covers exactly the link's paid attributes, carries
// the link's terms and is active. Anything else records nothing.
//
// Drive can withdraw a grant bound to it, never mint or widen one. It does
// so whenever a link stops carrying its grant (billingheld.go in the store,
// sweepLinkBilling here), so a link that ends, however it ends, stops being
// paid for.

// linkFunding is what a sharer's client sends to fund a link: the id of the
// grant it created at the platform. Whatever else it sends is ignored.
type linkFunding struct {
	GrantID string `json:"grant_id"`
}

var (
	errGrantTaken      = errors.New("this payment authorisation already belongs to a link")
	errFundingRefused  = errors.New("funding_refused: that payment authorisation is not one for this link")
	errLinkUnfunded    = errors.New("unfunded: the owner of this link has not paid for what it asks visitors to prove yet")
	errBearerMintGone  = errors.New("gone: Drive no longer pays for a link with the caller's token. Authorise the payment at the platform, made out to the link, and send its grant_id (@privasys/drive-sdk fundShareLink)")
	errFundAfterCreate = errors.New("a link is funded after it is created: create it, then send the payment authorisation made out to it to its billing-grant route")
)

// billingAwaiting is a link whose paid attributes nobody has funded yet.
const billingAwaiting = "awaiting_funding"

// unfundedLinkLifetime is how long a link asking for paid attributes may
// wait for its funding before the sweep removes it.
const unfundedLinkLifetime = 24 * time.Hour

// heldGrantGrace keeps the sweep off a grant recorded for a link that is
// still being written.
const heldGrantGrace = 10 * time.Minute

// verifyFunding reads the grant f names, as Drive, and records it into meta
// when it is this link's payment: bound to Drive's client and to linkID,
// standing, active, for exactly meta.PaidAttrs and on meta's terms, and on
// no other link. A refusal is logged with the grant id and the failing
// field, never the payer, and records nothing.
func (s *Server) verifyFunding(ctx context.Context, linkID string, meta *linkMeta, f *linkFunding) error {
	m := s.marketClient()
	if m == nil {
		return errNoMarket
	}
	id, err := uuid.Parse(strings.TrimSpace(f.GrantID))
	if err != nil {
		return badChoice("grant_id is not a payment authorisation")
	}
	refuse := func(field string) error {
		log.Printf("link funding: grant %s for link %.8s refused: %s", id, linkID, field)
		return errFundingRefused
	}
	ag, err := m.AppGrant(ctx, id.String())
	if errors.Is(err, attrbilling.ErrGrantNotFound) {
		return refuse("not bound to this app")
	}
	if err != nil {
		return err
	}
	cfg := s.CurrentConfig()
	switch {
	case cfg == nil || ag.ClientID != cfg.OIDCClientID:
		return refuse("client_id")
	case ag.LinkRef == nil || *ag.LinkRef != attrbilling.LinkRef(linkID):
		return refuse("link_ref")
	case !ag.Standing:
		return refuse("standing")
	case !ag.Active:
		return refuse("active")
	case !sameKeys(ag.Attributes, meta.PaidAttrs):
		return refuse("attributes")
	}
	maxUses := 0
	if ag.MaxUses != nil {
		maxUses = *ag.MaxUses
	}
	var limit int64
	if ag.SpendLimitCredits != nil {
		limit = *ag.SpendLimitCredits
	}
	if meta.OneOff {
		if maxUses != 1 {
			return refuse("max_uses")
		}
	} else if maxUses != 0 {
		return refuse("max_uses")
	} else if limit != meta.SpendLimitCredits {
		return refuse("spend_limit_credits")
	}
	taken, err := s.Grants.LinkMetaMentions(ctx, id.String())
	if err != nil {
		return err
	}
	if taken {
		return errGrantTaken
	}
	catalogue, err := m.AppCatalogue(ctx)
	if err != nil {
		return err
	}
	meta.BillingGrant = id.String()
	meta.BillingStanding = true
	meta.BillingCredits = creditsFor(catalogue, meta.PaidAttrs)
	meta.BillingExpires = ""
	// A grant that ends before the link stops the link then (billingStateOf).
	if ag.ExpiresAt != nil {
		meta.BillingExpires = ag.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return nil
}

// sameKeys reports whether the grant's lines cover exactly keys.
func sameKeys(lines []attrbilling.Line, keys []string) bool {
	if len(lines) != len(keys) {
		return false
	}
	got := make([]string, 0, len(lines))
	for _, l := range lines {
		got = append(got, l.Key)
	}
	want := append([]string(nil), keys...)
	sort.Strings(got)
	sort.Strings(want)
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// creditsFor is what one visitor proving keys costs.
func creditsFor(catalogue []attrbilling.Attribute, keys []string) int64 {
	price := make(map[string]int64, len(catalogue))
	for _, a := range catalogue {
		price[a.Key] = a.PriceCredits
	}
	var total int64
	for _, k := range keys {
		total += price[k]
	}
	return total
}

// holdFunding records that a link carries grantID, so it is withdrawn once
// the link no longer does.
func (s *Server) holdFunding(ctx context.Context, tenantID, linkID, grantID string) {
	if grantID == "" {
		return
	}
	if err := s.Store.HoldBillingGrant(ctx, tenantID, linkID, grantID); err != nil {
		log.Printf("link funding: holding grant %s for link %.8s: %v", grantID, linkID, err)
	}
}

// withdrawHeld withdraws one held grant at the platform, as Drive, and
// forgets it once the platform confirms (an unknown grant is gone already).
// A failure stays held and is retried by the sweep.
func (s *Server) withdrawHeld(ctx context.Context, grantID string) error {
	m := s.marketClient()
	if m == nil {
		err := errNoMarket
		_ = s.Store.NoteBillingWithdrawFailed(ctx, grantID, err.Error())
		return err
	}
	err := m.AppRevoke(ctx, grantID)
	if err == nil || errors.Is(err, attrbilling.ErrGrantNotFound) {
		return s.Store.ReleaseBillingGrant(ctx, grantID)
	}
	_ = s.Store.NoteBillingWithdrawFailed(ctx, grantID, err.Error())
	return err
}

// linkCarries reports whether the link linkID still carries grantID now.
func (s *Server) linkCarries(ctx context.Context, linkID, grantID string, now time.Time) (carries, gone bool) {
	g, err := s.Grants.Get(ctx, linkID)
	if err != nil {
		return false, true
	}
	if g.Subject != grants.SubjectLink || !g.IsActive(now) {
		return false, false
	}
	meta, err := parseLinkMeta(g.Meta)
	if err != nil {
		return false, false
	}
	return meta.BillingGrant == grantID, false
}

// sweepLinkBilling withdraws every held grant its link no longer carries,
// and removes links that waited too long for their funding.
func (s *Server) sweepLinkBilling(ctx context.Context, now time.Time) {
	held, err := s.Store.ListHeldBillingGrants(ctx)
	if err != nil {
		log.Printf("link funding sweep: %v", err)
		return
	}
	for _, h := range held {
		carries, gone := s.linkCarries(ctx, h.LinkID, h.GrantID, now)
		if carries || (gone && now.Sub(h.HeldAt) < heldGrantGrace) {
			continue
		}
		if err := s.withdrawHeld(ctx, h.GrantID); err != nil {
			log.Printf("link funding sweep: withdrawing grant %s (attempt %d): %v", h.GrantID, h.Attempts+1, err)
		}
	}
	links, err := s.Grants.ListForRawSubject(ctx, grants.SubjectLink)
	if err != nil {
		log.Printf("link funding sweep: links: %v", err)
		return
	}
	for _, g := range links {
		meta, err := parseLinkMeta(g.Meta)
		if err != nil || len(meta.PaidAttrs) == 0 || meta.BillingGrant != "" || now.Sub(g.CreatedAt) < unfundedLinkLifetime {
			continue
		}
		if err := s.Grants.Revoke(ctx, g.TenantID, g.ID); err != nil {
			log.Printf("link funding sweep: removing unfunded link %.8s: %v", g.ID, err)
			continue
		}
		log.Printf("link funding sweep: removed link %.8s, never funded", g.ID)
	}
}

// parseLinkMeta reads a link grant's meta.
func parseLinkMeta(raw string) (*linkMeta, error) {
	var m linkMeta
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil, err
	}
	return &m, nil
}
