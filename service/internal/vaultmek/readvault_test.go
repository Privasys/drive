package vaultmek

import (
	"bytes"
	"context"
	"testing"

	vsdk "github.com/Privasys/enclave-vaults-client/go/vault"
)

// Load answers from memory; ReadVault asks the vaults and leaves what is held
// alone.
func TestReadVaultIgnoresTheKeyInMemory(t *testing.T) {
	const handle = "apps.privasys.org/a/data/b/mek/v1"
	c := &Client{meks: map[string][]byte{handle: []byte("held")}}
	ref := Ref{Handle: handle, Threshold: 1} // no vault to ask
	if mek, err := c.Load(context.Background(), ref); err != nil || string(mek) != "held" {
		t.Fatalf("load: %q %v, want the held key", mek, err)
	}
	if _, err := c.ReadVault(context.Background(), ref); err == nil {
		t.Fatal("a key no vault serves was reported readable")
	}
	if mek, err := c.Load(context.Background(), ref); err != nil || string(mek) != "held" {
		t.Fatalf("after a failed read: %q %v, want the held key still", mek, err)
	}
}

// Only shares that fit the key count, whichever vaults hold the bad ones.
func TestFittingSharesCountsOnlySharesOfTheKey(t *testing.T) {
	split := func(b byte) ([]byte, []*vsdk.Share) {
		key := bytes.Repeat([]byte{b}, 32)
		sh, err := vsdk.ShamirSplit(key, 2, 4)
		if err != nil {
			t.Fatal(err)
		}
		return key, sh
	}
	mek, ok := split(7)
	_, bad := split(9)
	for name, c := range map[string]struct {
		shares []*vsdk.Share
		want   int
	}{
		"all four":                     {ok, 4},
		"one vault silent":             {ok[1:], 3},
		"one share is wrong":           {[]*vsdk.Share{bad[0], ok[1], ok[2], ok[3]}, 3},
		"two wrong, up front":          {[]*vsdk.Share{bad[0], bad[1], ok[2], ok[3]}, 2},
		"too few":                      {ok[:1], 0},
		"none fits":                    {bad, 0},
		"only one, repeated":           {[]*vsdk.Share{ok[2], ok[2], ok[2], ok[2]}, 0},
		"a wrong one repeats a number": {[]*vsdk.Share{bad[0], ok[0], ok[1], ok[2]}, 3},
	} {
		if got := fittingShares(c.shares, 2, mek); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
	// Any vault returning any other's share is one share short.
	for to := range ok {
		for from := range ok {
			if to == from {
				continue
			}
			set := append([]*vsdk.Share(nil), ok...)
			set[to] = ok[from]
			for needed := 2; needed <= 3; needed++ {
				key, shares := mek, set
				if needed == 3 {
					key = bytes.Repeat([]byte{5}, 32)
					three, err := vsdk.ShamirSplit(key, 3, 4)
					if err != nil {
						t.Fatal(err)
					}
					three[to] = three[from]
					shares = three
				}
				if got := fittingShares(shares, needed, key); got != 3 {
					t.Errorf("needed %d, vault %d returns vault %d's share: %d, want 3", needed, to, from, got)
				}
			}
		}
	}
}
