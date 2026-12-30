package vaultmek

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	vsdk "github.com/Privasys/enclave-vaults-client/go/vault"
)

// vaultSet is four vaults that keep the shares they are given.
type vaultSet struct {
	shares map[string]*vsdk.Share // endpoint -> share of the new generation
	down   map[string]bool
	fails  map[string]bool // goes down between the look and the write
}

func (v *vaultSet) client(handle string, mek []byte) *Client {
	c := &Client{meks: map[string][]byte{handle: mek}, Identify: fourMembers}
	c.shareReader = func(_ context.Context, ep string, _ Ref, _ string) (*vsdk.Share, error) {
		if v.down[ep] {
			return nil, errors.New("connection refused")
		}
		if sh := v.shares[ep]; sh != nil {
			return sh, nil
		}
		return nil, &vsdk.ErrVaultError{Message: "key not found"}
	}
	c.shareCreator = func(_ context.Context, _ Bundle, _, ep string, sh *vsdk.Share, _ *vsdk.Renewal) error {
		if v.down[ep] || v.fails[ep] {
			return errors.New("connection refused")
		}
		if v.shares[ep] != nil {
			return errors.New("key already exists")
		}
		v.shares[ep] = sh
		return nil
	}
	return c
}

var fourEndpoints = []string{"v0", "v1", "v2", "v3"}

const oldHandle, nextHandle = "apps.privasys.org/a/data/b/mek/v1", "apps.privasys.org/a/data/b/mek/v2"

// Nothing is written while a vault is down. One that goes down during the
// renewal leaves a half-made generation, and the next attempt finishes it with
// shares of the same key.
func TestRegenerateFinishesAnInterruptedCreation(t *testing.T) {
	mek := bytes.Repeat([]byte{7}, 32)
	b := Bundle{Grant: "g", MrenclaveHex: knownBuild, Endpoints: fourEndpoints, Threshold: 2}
	for i, dead := range fourEndpoints {
		v := &vaultSet{shares: map[string]*vsdk.Share{}, down: map[string]bool{dead: true}}
		c := v.client(oldHandle, mek)
		if _, err := c.Regenerate(context.Background(), Ref{Handle: oldHandle}, b); err == nil || len(v.shares) != 0 {
			t.Fatalf("%s down: %d shares made, %v", dead, len(v.shares), err)
		}
		v.down, v.fails = nil, map[string]bool{dead: true}
		if _, err := c.Regenerate(context.Background(), Ref{Handle: oldHandle}, b); err == nil {
			t.Fatalf("%s down: the key was renewed", dead)
		}
		if len(v.shares) != i {
			t.Fatalf("%d shares were made, want %d", len(v.shares), i)
		}
		if i > 0 {
			// Down again: nothing may be taken.
			v.down = map[string]bool{dead: true}
			if _, err := c.Regenerate(context.Background(), Ref{Handle: oldHandle}, b); err == nil {
				t.Fatalf("%s still down: the key was renewed", dead)
			}
		}
		v.down, v.fails = nil, nil
		first := v.shares["v0"]
		ref, err := c.Regenerate(context.Background(), Ref{Handle: oldHandle}, b)
		if err != nil || ref.Handle != nextHandle {
			t.Fatalf("%s back: %v", dead, err)
		}
		if first != nil && v.shares["v0"] != first {
			t.Error("a share already there was replaced")
		}
		got, err := c.ReadVault(context.Background(), ref)
		if err != nil || !bytes.Equal(got, mek) {
			t.Errorf("%s back: read back: %v", dead, err)
		}
		// Shares from the earlier attempt are older than today.
		if (ref.RotatedAt == 0) != (i > 0) {
			t.Errorf("%s back: %d older shares, RotatedAt %d", dead, i, ref.RotatedAt)
		}
	}
}

// A generation an earlier attempt made, in part or whole, is due again at
// once; the renewal after it is a clean one, with its date.
func TestAFinishedGenerationIsRenewedOnceMore(t *testing.T) {
	mek := bytes.Repeat([]byte{7}, 32)
	_, own := splitKey(t, 7)
	// The vaults in another order than the earlier attempt had them.
	b := Bundle{Grant: "g", MrenclaveHex: knownBuild, Endpoints: []string{"v3", "v0", "v1", "v2"}, Threshold: 2}
	for name, shares := range map[string]map[string]*vsdk.Share{
		"in part": {"v0": own[0], "v1": own[1]},
		"whole":   {"v0": own[0], "v1": own[1], "v2": own[2], "v3": own[3]},
	} {
		v := &vaultSet{shares: shares}
		c := v.client(oldHandle, mek)
		ref, err := c.Regenerate(context.Background(), Ref{Handle: oldHandle}, b)
		if err != nil || ref.RotatedAt != 0 {
			t.Fatalf("%s: RotatedAt %d, %v; want due at once", name, ref.RotatedAt, err)
		}
		if _, err := c.ReadVault(context.Background(), ref); err != nil {
			t.Errorf("%s: read back: %v", name, err)
		}
		v.shares = map[string]*vsdk.Share{} // nothing at the generation after
		next, err := c.Regenerate(context.Background(), ref, b)
		if err != nil || next.Handle == ref.Handle || next.RotatedAt == 0 {
			t.Fatalf("%s: the renewal after it: %s, RotatedAt %d, %v", name, next.Handle, next.RotatedAt, err)
		}
		if got, err := c.ReadVault(context.Background(), next); err != nil || !bytes.Equal(got, mek) {
			t.Errorf("%s: read back of the renewal: %v", name, err)
		}
	}
}

// Only the vault's own words for "no key here" count as a missing share. The
// texts are the vault's (enclave-os-vault, load_for and tomb.rs).
func TestOnlyTheVaultsNotFoundCountsAsMissing(t *testing.T) {
	if !keyNotFound(fmt.Errorf("export: %w", &vsdk.ErrVaultError{Message: "key not found"})) {
		t.Error("the vault's answer for no key is not recognised: no key could be renewed")
	}
	for _, err := range []error{
		nil,
		errors.New("key not found"), // not said by a vault
		&vsdk.ErrVaultError{Message: "caller is not in policy.principals"},
		&vsdk.ErrVaultError{Message: "key deleted at 1 (DeleteKey)"},
		&vsdk.ErrVaultError{Message: "kv store not initialised"},
	} {
		if keyNotFound(err) {
			t.Errorf("%v counts as a missing share", err)
		}
	}
}

// genSet is four vaults that keep every generation apart, and may answer with
// an error of their own at a handle.
type genSet struct {
	shares map[string]*vsdk.Share // "handle endpoint" -> share
	says   map[string]error       // "handle endpoint" -> answer
}

func (g *genSet) client(mek []byte) *Client {
	c := &Client{meks: map[string][]byte{oldHandle: mek}, Identify: fourMembers}
	c.shareReader = func(_ context.Context, ep string, ref Ref, _ string) (*vsdk.Share, error) {
		at := ref.Handle + " " + ep
		if err := g.says[at]; err != nil {
			return nil, err
		}
		if sh := g.shares[at]; sh != nil {
			return sh, nil
		}
		return nil, &vsdk.ErrVaultError{Message: vaultKeyNotFound}
	}
	c.shareCreator = func(_ context.Context, _ Bundle, handle, ep string, sh *vsdk.Share, _ *vsdk.Renewal) error {
		at := handle + " " + ep
		if g.shares[at] != nil || g.says[at] != nil {
			return errors.New("handle already exists")
		}
		g.shares[at] = sh
		return nil
	}
	return c
}

// A generation whose shares do not fit the key, or that was deleted, is passed over, untouched: the renewal
// goes to the one after it, dated as new.
func TestRegeneratePassesOverABlockedGeneration(t *testing.T) {
	mek := bytes.Repeat([]byte{7}, 32)
	_, other := splitKey(t, 9)
	_, own := splitKey(t, 7)
	b := Bundle{Grant: "g", MrenclaveHex: knownBuild, Endpoints: fourEndpoints, Threshold: 2}
	const base = "apps.privasys.org/a/data/b/mek/v"
	said := func(m string) error { return &vsdk.ErrVaultError{Message: m} }
	for name, c := range map[string]struct {
		shares []*vsdk.Share // at v2
		says   error         // v1's answer at v2
		want   string        // "" when it has to stop
	}{
		"all another key":      {shares: other, want: base + "3"},
		"half another key":     {shares: other[:2], want: base + "3"},
		"one wrong":            {shares: []*vsdk.Share{own[0], own[1], own[2], other[3]}, want: base + "3"},
		"one twice":            {shares: []*vsdk.Share{own[0], own[0]}, want: base + "3"},
		"deleted":              {says: said("key deleted at 1 (delete)"), want: base + "3"},
		"deleted, others fit":  {shares: []*vsdk.Share{own[0], nil, own[2], own[3]}, says: said("key deleted at 1 (delete)"), want: base + "3"},
		"deleted, not a vault": {says: errors.New("key deleted at 1 (delete)")},
		"expired":              {says: said("key has expired")},
		"closed to this build": {says: said("caller is not in policy.principals (x)")},
		"a vault is down":      {says: errors.New("connection refused")},
		"wrong, and one down":  {shares: []*vsdk.Share{other[0], nil, other[2], other[3]}, says: errors.New("connection refused")},
		"another answer":       {says: said("kv store not initialised")},
	} {
		g := &genSet{shares: map[string]*vsdk.Share{}, says: map[string]error{}}
		for i, sh := range c.shares {
			if sh != nil {
				g.shares[fmt.Sprintf("%s2 v%d", base, i)] = sh
			}
		}
		if c.says != nil {
			g.says[base+"2 v1"] = c.says
		}
		before := len(g.shares)
		cl := g.client(mek)
		ref, err := cl.Regenerate(context.Background(), Ref{Handle: oldHandle}, b)
		if c.want == "" {
			if err == nil || len(g.shares) != before {
				t.Errorf("%s: %s, %v, %d shares written; want a stop", name, ref.Handle, err, len(g.shares)-before)
			}
			continue
		}
		if err != nil || ref.Handle != c.want || ref.RotatedAt == 0 || len(g.shares) != before+4 {
			t.Errorf("%s: %s, RotatedAt %d, %d shares written, %v", name, ref.Handle, ref.RotatedAt, len(g.shares)-before, err)
			continue
		}
		if got, err := cl.ReadVault(context.Background(), ref); err != nil || !bytes.Equal(got, mek) {
			t.Errorf("%s: read back: %v", name, err)
		}
		if _, held := cl.meks[base+"2"]; held {
			t.Errorf("%s: the blocked generation is held", name)
		}
	}

	// Deleted on one vault, no definite answer from another.
	for _, m := range []error{errors.New("connection refused"), said("key has expired"), said("caller is not in policy.principals")} {
		g := &genSet{shares: map[string]*vsdk.Share{}, says: map[string]error{base + "2 v0": said("key deleted at 1 (delete)"), base + "2 v3": m}}
		if _, err := g.client(mek).Regenerate(context.Background(), Ref{Handle: oldHandle}, b); err == nil || len(g.shares) != 0 {
			t.Errorf("deleted on one, %v on another: %v, %d shares written", m, err, len(g.shares))
		}
	}

	// It does not go on for ever, whatever blocks it.
	g := &genSet{shares: map[string]*vsdk.Share{}, says: map[string]error{}}
	for v := 2; v <= maxBlockedGenerations+2; v++ {
		if v%2 == 0 {
			g.says[fmt.Sprintf("%s%d v0", base, v)] = said("key deleted at 1 (delete)")
			continue
		}
		g.shares[fmt.Sprintf("%s%d v0", base, v)] = other[0]
		g.shares[fmt.Sprintf("%s%d v1", base, v)] = other[1]
	}
	before := len(g.shares)
	if _, err := g.client(mek).Regenerate(context.Background(), Ref{Handle: oldHandle}, b); err == nil || len(g.shares) != before {
		t.Errorf("all blocked: %v, %d shares written", err, len(g.shares)-before)
	}
}

func TestReadVaultNeedsAShareOfTheKeyFromEveryVault(t *testing.T) {
	key, ok := splitKey(t, 7)
	_, bad := splitKey(t, 9)
	refused := errors.New("caller is not in policy.principals")
	check := func(name string, set []*vsdk.Share, held []byte, wantErr string) {
		t.Helper()
		c, ref := fourVaults(set, refused)
		if held != nil {
			c.meks[ref.Handle] = held
		}
		got, err := c.ReadVault(context.Background(), ref)
		if wantErr == "" {
			if err != nil || !bytes.Equal(got, key) {
				t.Errorf("%s: %v", name, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Errorf("%s: %v, want %q", name, err, wantErr)
		}
	}
	for _, held := range [][]byte{nil, key} {
		check("all four", ok, held, "")
		for i := range ok {
			set := append([]*vsdk.Share(nil), ok...)
			set[i] = nil
			check(fmt.Sprintf("v%d refuses", i), set, held, fmt.Sprintf("v%d gives no share back: caller is not in policy.principals", i))
			set[i] = bad[i]
			check(fmt.Sprintf("v%d is wrong", i), set, held, "vault")
			set[i] = ok[(i+1)%4]
			check(fmt.Sprintf("v%d copies another", i), set, held, "same share as another vault")
		}
	}
	check("a whole other key", bad, key, "not the one in use")
}

// Whatever is there already, the finished set is one key: any two (or three)
// of its shares give it.
func TestCompleteSharesGivesOneKey(t *testing.T) {
	mek := bytes.Repeat([]byte{7}, 32)
	for _, needed := range []int{2, 3} {
		split, err := vsdk.ShamirSplit(mek, needed, 5)
		if err != nil {
			t.Fatal(err)
		}
		for mask := 0; mask < 1<<5; mask++ {
			var have []*vsdk.Share
			for i, s := range split {
				if mask&(1<<i) != 0 {
					have = append(have, s)
				}
			}
			all, err := completeShares(mek, have, needed, 5)
			if err != nil || len(all) != 5 {
				t.Fatalf("needed %d, have %05b: %d shares, %v", needed, mask, len(all), err)
			}
			if got := fittingShares(all, needed, mek); got != 5 {
				t.Errorf("needed %d, have %05b: %d of 5 are shares of the key", needed, mask, got)
			}
			for i, s := range have {
				if all[i] != s {
					t.Fatal("a share already there was changed")
				}
			}
		}
	}
}

// One good share, one wrong, two vaults that refuse the measurement: approving
// it gives the shares that are missing, so the refusal is reported.
func TestARefusedMeasurementIsReportedWhenNothingFits(t *testing.T) {
	key, ok := splitKey(t, 7)
	_, bad := splitKey(t, 9)
	c, ref := fourVaults([]*vsdk.Share{ok[0], bad[1], nil, nil}, errors.New("caller is not in policy.principals"))
	_, err := c.LoadFitting(context.Background(), ref, func(m []byte) bool { return bytes.Equal(m, key) })
	if !errors.Is(err, ErrKeyDoesNotFit) || !PrincipalMismatch(err) {
		t.Fatalf("got %v", err)
	}
}

// A generation left half-made is finished only when the shares that are there
// hold exactly the policy that is carried: they keep that of their creation.
func TestAHalfMadeGenerationIsFinishedOnlyUnderTheCarriedPolicy(t *testing.T) {
	const next = "apps.privasys.org/a/data/b/mek/v2"
	const carried = `{"principals":{"tees":[]}}`
	for name, c := range map[string]struct {
		policy  string
		version uint32
		err     error
		blocked bool
		shares  int // on the vaults afterwards
	}{
		"the same policy": {policy: carried, version: 3, shares: 4},
		"another policy":  {policy: `{"principals":{"tees":[1]}}`, version: 3, blocked: true, shares: 1},
		"another version": {policy: carried, version: 2, blocked: true, shares: 1},
		"no answer":       {err: errors.New("connection refused"), shares: 1},
	} {
		mek, own := splitKey(t, 7)
		g := &genSet{shares: map[string]*vsdk.Share{next + " v0": own[0]}, says: map[string]error{}}
		cl := g.client(mek)
		cl.carrier = func(context.Context, Ref, []byte) (vsdk.Renewal, error) {
			return vsdk.Renewal{Policy: json.RawMessage(carried), PolicyVersion: 3}, nil
		}
		cl.policyReader = func(_ context.Context, ep string, _ Ref, _ string) (json.RawMessage, uint32, error) {
			if ep != "v0" {
				t.Errorf("%s: %s holds no share and was asked", name, ep)
			}
			return json.RawMessage(c.policy), c.version, c.err
		}
		old := Ref{Handle: oldHandle, Endpoints: fourEndpoints, Threshold: 2}
		b := Bundle{Grant: "g", MrenclaveHex: knownBuild, Endpoints: fourEndpoints, Threshold: 2, CarryFrom: &old}
		_, err := cl.finishShares(context.Background(), b, Ref{Handle: next, Endpoints: fourEndpoints, Threshold: 2}, mek)
		if (err == nil) != (c.shares == 4) || errors.Is(err, errGenerationBlocked) != c.blocked || len(g.shares) != c.shares {
			t.Errorf("%s: %v, %d shares", name, err, len(g.shares))
		}
	}
}

// A key whose rules take no bound approval is not renewed.
func TestOnlyAKeyWithBoundApprovalsCarriesItsPolicy(t *testing.T) {
	policy := func(binding int) json.RawMessage {
		p := vsdk.KeyPolicy{Operations: []vsdk.OperationRule{{
			Ops:      []vsdk.Operation{vsdk.OpUpdatePolicy},
			Requires: []vsdk.Condition{{OidcStepUp: &vsdk.OidcStepUpCond{Binding: uint8(binding)}}},
		}}}
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if err := mayCarry(oldHandle, policy(2)); err != nil {
		t.Errorf("binding 2: %v", err)
	}
	for name, p := range map[string]json.RawMessage{"binding 1": policy(1), "no rule": json.RawMessage(`{}`), "not a policy": json.RawMessage(`[]`)} {
		if mayCarry(oldHandle, p) == nil {
			t.Errorf("%s: carried", name)
		}
	}
}
