package vaultmek

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	vsdk "github.com/Privasys/enclave-vaults-client/go/vault"
)

func splitKey(t *testing.T, b byte) ([]byte, []*vsdk.Share) {
	t.Helper()
	key := bytes.Repeat([]byte{b}, 32)
	sh, err := vsdk.ShamirSplit(key, 2, 4)
	if err != nil {
		t.Fatal(err)
	}
	return key, sh
}

// fourVaults answers for v0 to v3 with the given shares; a nil one refuses.
func fourVaults(shares []*vsdk.Share, refusal error) (*Client, Ref) {
	ref := Ref{Handle: "apps.privasys.org/a/data/b/mek/v1", Threshold: 2, Endpoints: []string{"v0", "v1", "v2", "v3"}}
	c := &Client{meks: map[string][]byte{}}
	c.shareReader = func(_ context.Context, ep string, _ Ref, _ string) (*vsdk.Share, error) {
		if sh := shares[ep[1]-'0']; sh != nil {
			return sh, nil
		}
		return nil, refusal
	}
	return c, ref
}

func TestLoadFittingFindsTheKeyWhateverShareIsBad(t *testing.T) {
	key, ok := splitKey(t, 7)
	_, bad := splitKey(t, 9)
	fits := func(m []byte) bool { return bytes.Equal(m, key) }
	refused := errors.New("no such key")

	sets := map[string][]*vsdk.Share{"all four": ok}
	for i := range ok {
		one := append([]*vsdk.Share(nil), ok...)
		one[i] = bad[i]
		sets[fmt.Sprintf("vault %d has a wrong share", i)] = one
		gone := append([]*vsdk.Share(nil), ok...)
		gone[i] = nil
		sets[fmt.Sprintf("vault %d refuses", i)] = gone
		for j := range ok {
			if j == i {
				continue
			}
			both := append([]*vsdk.Share(nil), one...)
			both[j] = nil
			sets[fmt.Sprintf("vault %d wrong and vault %d refuses", i, j)] = both
			two := append([]*vsdk.Share(nil), one...)
			two[j] = bad[j]
			sets[fmt.Sprintf("vaults %d and %d hold another key", i, j)] = two
			copied := append([]*vsdk.Share(nil), ok...)
			copied[i] = ok[j]
			sets[fmt.Sprintf("vault %d returns vault %d's share", i, j)] = copied
		}
	}
	for name, set := range sets {
		c, ref := fourVaults(set, refused)
		got, err := c.LoadFitting(context.Background(), ref, fits)
		if err != nil || !bytes.Equal(got, key) {
			t.Errorf("%s: %v", name, err)
		}
		if !bytes.Equal(c.meks[ref.Handle], key) {
			t.Errorf("%s: the key is not held", name)
		}
	}
}

func TestLoadFittingNeverHoldsAKeyThatDoesNotFit(t *testing.T) {
	key, ok := splitKey(t, 7)
	_, bad := splitKey(t, 9)
	fits := func(m []byte) bool { return bytes.Equal(m, key) }
	for name, c := range map[string]struct {
		set  []*vsdk.Share
		want func(error) bool
	}{
		"three wrong":     {[]*vsdk.Share{ok[0], bad[1], bad[2], bad[3]}, func(e error) bool { return errors.Is(e, ErrKeyDoesNotFit) }},
		"all another key": {bad, func(e error) bool { return errors.Is(e, ErrKeyDoesNotFit) }},
		"one answers": {[]*vsdk.Share{ok[0], nil, nil, nil}, func(e error) bool {
			return !errors.Is(e, ErrKeyDoesNotFit) && PrincipalMismatch(e)
		}},
	} {
		cl, ref := fourVaults(c.set, errors.New("caller is not in policy.principals"))
		if _, err := cl.LoadFitting(context.Background(), ref, fits); err == nil || !c.want(err) {
			t.Errorf("%s: %v", name, err)
		}
		if len(cl.meks) != 0 {
			t.Errorf("%s: a key is held", name)
		}
	}
}

// A vault that never answers holds nothing up for long.
func TestLoadFittingDoesNotWaitForADeadVault(t *testing.T) {
	key, ok := splitKey(t, 7)
	c, ref := fourVaults(ok, nil)
	inner := c.shareReader
	c.shareReader = func(ctx context.Context, ep string, r Ref, tok string) (*vsdk.Share, error) {
		if ep == "v0" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return inner(ctx, ep, r, tok)
	}
	start := time.Now()
	got, err := c.LoadFitting(context.Background(), ref, func(m []byte) bool { return bytes.Equal(m, key) })
	if err != nil || !bytes.Equal(got, key) {
		t.Fatal(err)
	}
	if d := time.Since(start); d > stragglerWait+2*time.Second {
		t.Fatalf("took %s", d)
	}
}
