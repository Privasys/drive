package vaultmek

// Which vault groups Drive makes keys on. A key's shares go only to vaults of
// a published build in vaultbuilds.json, which is part of Drive's image, for
// Drive's own platform. A build comes off the list when nothing new may go to
// it; keys already there still open.
//
// When a vault release is rolled out, its builds are added here and that Drive
// is deployed before the new group becomes active. CI compares the list with
// the published releases (scripts/check-vault-builds.sh).

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	vsdk "github.com/Privasys/enclave-vaults-client/go/vault"
)

var (
	// ErrGroupNotAccepted: the group is not one Drive makes keys on.
	ErrGroupNotAccepted = errors.New("named group not accepted")
	// ErrGroupUnchecked: a vault of the group did not say who it is.
	ErrGroupUnchecked = errors.New("named group could not be checked")
)

// GroupRefused reports whether nothing was made because of the group.
func GroupRefused(err error) bool {
	return errors.Is(err, ErrGroupNotAccepted) || errors.Is(err, ErrGroupUnchecked)
}

// minMembers is the smallest group a key is made on.
const minMembers = 3

type vaultPlatform struct {
	Name     string `json:"name"`
	Issuer   string `json:"issuer"`
	Audience string `json:"audience"`
	Asset    string `json:"asset"`
	Builds   []struct {
		Release   string `json:"release"`
		Mrenclave string `json:"mrenclave"`
	} `json:"builds"`
}

//go:embed vaultbuilds.json
var vaultBuildsJSON []byte

// vaultPlatforms is the list; the first platform is production.
var vaultPlatforms = func() []vaultPlatform {
	var f struct {
		Platforms []vaultPlatform `json:"platforms"`
	}
	if err := json.Unmarshal(vaultBuildsJSON, &f); err != nil || len(f.Platforms) == 0 {
		panic(fmt.Sprintf("vaultbuilds.json: %d platforms, %v", len(f.Platforms), err))
	}
	return f.Platforms
}()

func (p *vaultPlatform) knows(mrenclave string) bool {
	for _, b := range p.Builds {
		if b.Mrenclave == mrenclave {
			return true
		}
	}
	return false
}

// UsePlatform says which platform Drive runs on, by the audience its runtime
// names. Anything unknown means production.
func (c *Client) UsePlatform(audience string) { c.audience = audience }

// platformFor is the platform a key's vaults must belong to. A key on record
// keeps its own, whatever the runtime says.
func (c *Client) platformFor(prev *Ref) (*vaultPlatform, error) {
	if prev != nil {
		for i := range vaultPlatforms {
			if p := &vaultPlatforms[i]; prev.Audience == p.Audience || prev.Audience == "" && p.knows(buildID(prev.MrenclaveHex)) {
				return p, nil
			}
		}
		if prev.Audience != "" {
			return nil, fmt.Errorf("%w: the key on record is of an unknown platform (%s)", ErrGroupNotAccepted, prev.Audience)
		}
	}
	for i := range vaultPlatforms {
		if vaultPlatforms[i].Audience == c.audience {
			return &vaultPlatforms[i], nil
		}
	}
	return &vaultPlatforms[0], nil
}

func buildID(mrenclave string) string { return strings.ToLower(strings.TrimSpace(mrenclave)) }

// acceptGroup decides whether a key may be made on the group b names, in the
// place of prev (nil for a first key), and returns b with what the vaults
// proved: their member ids, issuer and audience. Nothing is made without it
// (see createShare).
func (c *Client) acceptGroup(ctx context.Context, b Bundle, prev *Ref) (Bundle, error) {
	p, err := c.platformFor(prev)
	if err != nil {
		return b, err
	}
	refuse := func(format string, args ...any) (Bundle, error) {
		return b, fmt.Errorf("%w: %s", ErrGroupNotAccepted, fmt.Sprintf(format, args...))
	}
	b.MrenclaveHex = buildID(b.MrenclaveHex)
	if !p.knows(b.MrenclaveHex) {
		return refuse("%q is not a %s vault build this Drive knows", b.MrenclaveHex, p.Name)
	}
	least := 2
	if prev != nil {
		least = max(least, prev.needed())
	}
	if b.Threshold < least {
		return refuse("threshold %d, at least %d is needed", b.Threshold, least)
	}
	if n, want := len(b.Endpoints), max(minMembers, b.Threshold+1); n < want {
		return refuse("%d vaults, at least %d are needed with threshold %d", n, want, b.Threshold)
	}

	type answer struct {
		ep  string
		id  vsdk.VaultIdentity
		err error
	}
	ictx, cancel := context.WithTimeout(ctx, shareTimeout)
	defer cancel()
	answers := make(chan answer, len(b.Endpoints))
	for _, ep := range b.Endpoints {
		go func() {
			id, err := c.identify(ictx, b, ep)
			answers <- answer{ep, id, err}
		}()
	}
	billing := vsdk.ImplicitBillingID(p.Issuer, p.Audience)
	members := make(map[string]string, len(b.Endpoints)) // endpoint -> member id
	at := map[string]string{}                            // member id -> endpoint
	for range b.Endpoints {
		var a answer
		select {
		case a = <-answers:
		case <-ictx.Done():
			return b, fmt.Errorf("%w: %v", ErrGroupUnchecked, ictx.Err())
		}
		if a.err != nil {
			return b, fmt.Errorf("%w: %s: %v", ErrGroupUnchecked, a.ep, a.err)
		}
		if a.id.MemberID == "" || a.id.BillingID != billing {
			return refuse("%s does not serve %s for %s", a.ep, p.Issuer, p.Audience)
		}
		if other, twice := at[a.id.MemberID]; twice {
			return refuse("%s and %s are the same vault", other, a.ep)
		}
		at[a.id.MemberID], members[a.ep] = a.ep, a.id.MemberID
	}
	b.Issuer, b.Audience, b.members = p.Issuer, p.Audience, members
	return b, nil
}

// identify asks one vault who it is, over a connection attested as b's build.
func (c *Client) identify(ctx context.Context, b Bundle, ep string) (vsdk.VaultIdentity, error) {
	if c.Identify != nil {
		return c.Identify(ctx, ep)
	}
	tok := b.AttToken
	if tok == "" {
		tok = c.cachedFreshToken(time.Now().Unix())
	}
	vc, err := c.dial(ctx, ep, b.MrenclaveHex, b.AttServer, tok)
	if err != nil {
		return vsdk.VaultIdentity{}, err
	}
	defer vc.Close()
	return vc.GetVaultIdentity(ctx)
}

// sameMember says whether the vault now connected to is the one that was
// accepted at ep.
func (b *Bundle) sameMember(ep string, id vsdk.VaultIdentity) error {
	if want := b.members[ep]; want == "" || id.MemberID != want {
		return fmt.Errorf("%w: %s is not the vault that was accepted there", ErrGroupNotAccepted, ep)
	}
	return nil
}

// KnownGroup checks the group of a key that already exists and is about to
// protect another key.
func (c *Client) KnownGroup(ctx context.Context, ref Ref) error {
	tok := ref.AttToken
	if ft := c.cachedFreshToken(time.Now().Unix()); ft != "" {
		tok = ft
	}
	_, err := c.acceptGroup(ctx, Bundle{
		Endpoints: ref.Endpoints, MrenclaveHex: ref.MrenclaveHex,
		AttServer: ref.AttServer, AttToken: tok, Threshold: ref.needed(),
	}, &ref)
	return err
}
