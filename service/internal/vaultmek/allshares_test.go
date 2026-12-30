package vaultmek

import (
	"bytes"
	"context"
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
	c := &Client{meks: map[string][]byte{handle: mek}}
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
	b := Bundle{Grant: "g", Endpoints: fourEndpoints, Threshold: 2}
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
	b := Bundle{Grant: "g", Endpoints: []string{"v3", "v0", "v1", "v2"}, Threshold: 2}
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

// What is at the next handle but is not the tenant's key is never taken.
func TestRegenerateRefusesSharesOfAnotherKey(t *testing.T) {
	mek := bytes.Repeat([]byte{7}, 32)
	_, other := splitKey(t, 9)
	_, own := splitKey(t, 7)
	for name, shares := range map[string]map[string]*vsdk.Share{
		"all another key":  {"v0": other[0], "v1": other[1], "v2": other[2], "v3": other[3]},
		"half another key": {"v0": other[0], "v1": other[1]},
		"one wrong":        {"v0": own[0], "v1": own[1], "v2": own[2], "v3": other[3]},
		"one twice":        {"v0": own[0], "v1": own[0]},
	} {
		v := &vaultSet{shares: shares}
		before := len(shares)
		c := v.client(oldHandle, mek)
		if _, err := c.Regenerate(context.Background(), Ref{Handle: oldHandle}, Bundle{Grant: "g", Endpoints: fourEndpoints, Threshold: 2}); err == nil {
			t.Errorf("%s: taken", name)
		}
		if _, held := c.meks[nextHandle]; held || len(v.shares) != before {
			t.Errorf("%s: something was kept or written", name)
		}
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
