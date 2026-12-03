package api

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Privasys/drive/service/internal/attrbilling"
)

// Who pays for a link's paid attributes, and how Drive learns of it.
//
// The platform charges the account of the session that authorised the
// payment, and takes only its own tokens, which no app is ever given. So the
// sharer's browser authorises the payment with the platform itself (a
// standing billing grant, bound to the client the link's visitors sign in
// with) and hands Drive the grant's id and what it covers. Drive never holds
// anything that could charge the sharer for something else.
//
// Drive takes the grant on the sharer's word, because only its payer can
// read it. What that word can do is bounded:
//
//   - What must be PROVEN comes from the referential, never from here.
//   - A grant that does not exist, or does not cover the attributes, only
//     makes the link's own visitors fail to sign in.
//   - A grant somebody else pays for would charge them. Its id is known to
//     anyone who opened their link, so a grant already on a link, whoever's,
//     is refused.

// linkFunding is the payment authorisation a sharer's client sends with a
// link: the platform's answer when the grant was created.
type linkFunding struct {
	GrantID string `json:"grant_id"`
	// ExpiresAt is absent for a grant that lasts until it is withdrawn.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// Attributes are the disclosures it covers, priced for one visitor.
	Attributes []attrbilling.Line `json:"attributes"`
}

var errGrantTaken = errors.New("this payment authorisation already belongs to a link")

// maxFundedAttributes bounds what one link can list.
const maxFundedAttributes = 64

// catalogue is what the funding says is sold, in the shape the link's
// attributes are resolved against.
func (f *linkFunding) catalogue() ([]attrbilling.Attribute, error) {
	if len(f.Attributes) == 0 || len(f.Attributes) > maxFundedAttributes {
		return nil, badChoice("billing.attributes must list what the payment covers")
	}
	out := make([]attrbilling.Attribute, 0, len(f.Attributes))
	for _, l := range f.Attributes {
		ns, name, ok := strings.Cut(l.Key, ":")
		if !ok || ns == "" || name == "" {
			return nil, badChoice("billing.attributes: %q is not a marketplace attribute", l.Key)
		}
		// A free line would make its attribute required with nothing to pay
		// for it, and the charge would fall on the sign-in client's owner.
		if l.PriceCredits <= 0 {
			return nil, badChoice("billing.attributes: %q carries no price", l.Key)
		}
		out = append(out, attrbilling.Attribute{
			Key: l.Key, Namespace: ns, Name: name, Assurance: l.Assurance, PriceCredits: l.PriceCredits,
		})
	}
	return out, nil
}

// takeGrant checks the grant's id and that no link carries it, and writes it into
// meta. The caller holds linkFundMu until meta is stored.
func (s *Server) takeGrant(ctx context.Context, meta *linkMeta, f *linkFunding, credits int64) error {
	id, err := uuid.Parse(strings.TrimSpace(f.GrantID))
	if err != nil {
		return badChoice("billing.grant_id is not a payment authorisation")
	}
	taken, err := s.Grants.LinkMetaMentions(ctx, id.String())
	if err != nil {
		return fmt.Errorf("checking the payment authorisation: %w", err)
	}
	if taken {
		return errGrantTaken
	}
	meta.BillingGrant = id.String()
	meta.BillingStanding = true
	meta.BillingCredits = credits
	meta.BillingExpires = ""
	if f.ExpiresAt != nil {
		meta.BillingExpires = f.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return nil
}

// fundLink resolves a new link's attributes against what the sharer's
// payment covers. A government-backed attribute it does not cover is refused.
func (s *Server) fundLink(ctx context.Context, meta *linkMeta, f *linkFunding) (string, error) {
	if s.AttrRef == nil {
		return "", errNoReferential
	}
	ref, err := s.AttrRef.Load(ctx)
	if err != nil {
		return "", err
	}
	catalogue, err := f.catalogue()
	if err != nil {
		return "", err
	}
	attrs, paid, proven, err := canonicaliseAttributes(ref, catalogue, meta.Attrs)
	if err != nil {
		return "", err
	}
	if len(paid) == 0 {
		return "", badChoice("the chosen attributes are free: they need no payment")
	}
	credits := creditsFor(catalogue, paid)
	if err := s.takeGrant(ctx, meta, f, credits); err != nil {
		return "", err
	}
	meta.Attrs, meta.PaidAttrs, meta.ProvenAttrs = attrs, paid, proven
	return billingFunded, nil
}

// renewFunding gives an existing link a new payment authorisation, which must
// cover everything the link already commits to.
func (s *Server) renewFunding(ctx context.Context, meta *linkMeta, f *linkFunding) error {
	catalogue, err := f.catalogue()
	if err != nil {
		return err
	}
	covered := make(map[string]bool, len(catalogue))
	for _, a := range catalogue {
		covered[a.Key] = true
	}
	for _, k := range meta.PaidAttrs {
		if !covered[k] {
			return badChoice("the payment does not cover %q, which this link requires", k)
		}
	}
	return s.takeGrant(ctx, meta, f, creditsFor(catalogue, meta.PaidAttrs))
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
