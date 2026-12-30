package vaultmek

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"

	vsdk "github.com/Privasys/enclave-vaults-client/go/vault"
)

var knownBuild, testBuild = vaultPlatforms[0].Builds[0].Mrenclave, vaultPlatforms[1].Builds[0].Mrenclave

const prodAud, testAud = "privasys-platform", "privasys-platform-test"

// memberOf is a genuine vault of its own at each endpoint.
func memberOf(audience string) func(context.Context, string) (vsdk.VaultIdentity, error) {
	return func(_ context.Context, ep string) (vsdk.VaultIdentity, error) {
		return vsdk.VaultIdentity{MemberID: "member " + ep, BillingID: vsdk.ImplicitBillingID("https://privasys.id", audience)}, nil
	}
}

var fourMembers = memberOf(prodAud)

func TestTheListOfVaultBuilds(t *testing.T) {
	hex64 := regexp.MustCompile(`^[0-9a-f]{64}$`)
	seen := map[string]bool{}
	if len(vaultPlatforms) != 2 || vaultPlatforms[0].Audience != prodAud || vaultPlatforms[1].Audience != testAud {
		t.Fatalf("%+v", vaultPlatforms)
	}
	for _, p := range vaultPlatforms {
		if p.Issuer != "https://privasys.id" || len(p.Builds) == 0 {
			t.Errorf("%+v", p)
		}
		for _, b := range p.Builds {
			if !hex64.MatchString(b.Mrenclave) || seen[b.Mrenclave] || !strings.HasPrefix(b.Release, "vault-v") {
				t.Errorf("%s: %+v", p.Name, b)
			}
			seen[b.Mrenclave] = true
		}
	}
}

func TestWhichGroupsAKeyIsMadeOn(t *testing.T) {
	named := func(build string, threshold int, eps ...string) Bundle {
		return Bundle{Grant: "g", Handle: nextHandle, MrenclaveHex: build, Threshold: threshold, Endpoints: eps, Issuer: "https://other", Audience: "other"}
	}
	old := func(audience, build string, threshold int) *Ref {
		return &Ref{Handle: oldHandle, Audience: audience, MrenclaveHex: build, Threshold: threshold, Endpoints: fourEndpoints}
	}
	prod := named(knownBuild, 2, fourEndpoints...)
	oneVault := func(context.Context, string) (vsdk.VaultIdentity, error) { return fourMembers(nil, "v0") }
	silent := func(ctx context.Context, ep string) (vsdk.VaultIdentity, error) {
		if ep == "v2" {
			return vsdk.VaultIdentity{}, errors.New("no such host exists")
		}
		return fourMembers(ctx, ep)
	}
	for name, c := range map[string]struct {
		runs     string // the runtime's audience
		b        Bundle
		prev     *Ref
		identify func(context.Context, string) (vsdk.VaultIdentity, error)
		want     error
	}{
		"a first key":                      {b: prod},
		"three vaults":                     {b: named(knownBuild, 2, "v0", "v1", "v2")},
		"the build in capitals":            {b: named(" "+strings.ToUpper(knownBuild), 2, fourEndpoints...)},
		"a renewal":                        {b: prod, prev: old(prodAud, knownBuild, 2)},
		"from a build no longer listed":    {b: prod, prev: old(prodAud, "aa", 2)},
		"an old record with no audience":   {b: prod, prev: old("", knownBuild, 2)},
		"the test platform":                {runs: testAud, b: named(testBuild, 2, "v0", "v1", "v2"), identify: memberOf(testAud)},
		"the record keeps its platform":    {runs: testAud, b: prod, prev: old(prodAud, knownBuild, 2)},
		"another build":                    {b: named(strings.Repeat("ab", 32), 2, fourEndpoints...), want: ErrGroupNotAccepted},
		"no build":                         {b: named("", 2, fourEndpoints...), want: ErrGroupNotAccepted},
		"a test build in production":       {b: named(testBuild, 2, fourEndpoints...), identify: memberOf(testAud), want: ErrGroupNotAccepted},
		"a production key to test vaults":  {runs: testAud, b: named(testBuild, 2, fourEndpoints...), prev: old(prodAud, knownBuild, 2), identify: memberOf(testAud), want: ErrGroupNotAccepted},
		"the same, no audience on record":  {runs: testAud, b: named(testBuild, 2, fourEndpoints...), prev: old("", knownBuild, 2), identify: memberOf(testAud), want: ErrGroupNotAccepted},
		"a record of an unknown platform":  {b: prod, prev: old("other", knownBuild, 2), want: ErrGroupNotAccepted},
		"another audience":                 {b: prod, identify: memberOf(testAud), want: ErrGroupNotAccepted},
		"no threshold":                     {b: named(knownBuild, 0, fourEndpoints...), want: ErrGroupNotAccepted},
		"threshold 1":                      {b: named(knownBuild, 1, fourEndpoints...), want: ErrGroupNotAccepted},
		"a lower threshold than the key's": {b: prod, prev: old(prodAud, knownBuild, 3), want: ErrGroupNotAccepted},
		"two vaults":                       {b: named(knownBuild, 2, "v0", "v1"), want: ErrGroupNotAccepted},
		"no vault to spare":                {b: named(knownBuild, 3, "v0", "v1", "v2"), want: ErrGroupNotAccepted},
		"one vault under four names":       {b: prod, identify: oneVault, want: ErrGroupNotAccepted},
		"one name twice":                   {b: named(knownBuild, 2, "v0", "v1", "v0", "v2"), want: ErrGroupNotAccepted},
		"a vault that does not say who":    {b: prod, identify: silent, want: ErrGroupUnchecked},
	} {
		identify := c.identify
		if identify == nil {
			identify = fourMembers
		}
		cl := &Client{meks: map[string][]byte{oldHandle: make([]byte, 32)}, audience: c.runs, Identify: identify}
		made := 0
		cl.shareCreator = func(context.Context, Bundle, string, string, *vsdk.Share, *vsdk.Renewal) error { made++; return nil }
		cl.shareReader = func(context.Context, string, Ref, string) (*vsdk.Share, error) {
			return nil, &vsdk.ErrVaultError{Message: vaultKeyNotFound}
		}
		var ref Ref
		var err error
		if c.prev != nil {
			ref, err = cl.Regenerate(context.Background(), *c.prev, c.b)
		} else {
			ref, err = cl.Provision(context.Background(), c.b)
		}
		if c.want != nil {
			if !errors.Is(err, c.want) || !GroupRefused(err) || made != 0 {
				t.Errorf("%s: %v, %d shares made; want %v", name, err, made, c.want)
			}
			continue
		}
		aud := prodAud
		if c.runs == testAud && c.prev == nil {
			aud = testAud
		}
		if err != nil || made != len(c.b.Endpoints) || ref.Issuer != "https://privasys.id" || ref.Audience != aud || ref.Threshold != c.b.Threshold {
			t.Errorf("%s: %+v, %v, %d shares made", name, ref, err, made)
		}
		// The same decision for a key that is to protect another.
		if c.prev == nil {
			kref := Ref{Endpoints: c.b.Endpoints, MrenclaveHex: c.b.MrenclaveHex, Threshold: 2}
			if err := cl.KnownGroup(context.Background(), kref); err != nil {
				t.Errorf("%s: KnownGroup: %v", name, err)
			}
			cl.Identify = oneVault
			if err := cl.KnownGroup(context.Background(), kref); !errors.Is(err, ErrGroupNotAccepted) {
				t.Errorf("%s: KnownGroup of one vault: %v", name, err)
			}
		}
	}

	// A key that is already there is recorded as its vaults proved it.
	taken := &Client{meks: map[string][]byte{}, Identify: fourMembers}
	taken.shareCreator = func(context.Context, Bundle, string, string, *vsdk.Share, *vsdk.Renewal) error {
		return errors.New("handle already exists")
	}
	if ref, err := taken.Provision(context.Background(), prod); err == nil || GroupRefused(err) || ref.Handle != nextHandle ||
		ref.Audience != prodAud || ref.Issuer != "https://privasys.id" || ref.RotatedAt != 0 || len(taken.meks) != 0 {
		t.Errorf("a key already there: %+v, %v", ref, err)
	}

	// A new key in the place of another needs no fewer shares either.
	cl := &Client{meks: map[string][]byte{}, Identify: fourMembers}
	b := prod
	b.Replaces = old(prodAud, knownBuild, 3)
	if _, err := cl.Provision(context.Background(), b); !errors.Is(err, ErrGroupNotAccepted) {
		t.Errorf("a new key with a lower threshold: %v", err)
	}
}

// A share goes only to the vault that was accepted at that endpoint.
func TestAShareGoesToTheAcceptedVaultOnly(t *testing.T) {
	b := Bundle{MrenclaveHex: knownBuild, Threshold: 2, Endpoints: fourEndpoints}
	id, _ := fourMembers(nil, "v0")
	if err := b.sameMember("v0", id); !errors.Is(err, ErrGroupNotAccepted) {
		t.Errorf("a group that was not checked: %v", err)
	}
	b, err := (&Client{Identify: fourMembers}).acceptGroup(context.Background(), b, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.sameMember("v0", id); err != nil {
		t.Error(err)
	}
	if err := b.sameMember("v1", id); !errors.Is(err, ErrGroupNotAccepted) {
		t.Errorf("v0 at v1's address: %v", err)
	}
}
