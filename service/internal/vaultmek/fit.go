package vaultmek

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"time"

	vsdk "github.com/Privasys/enclave-vaults-client/go/vault"
)

// Any threshold of shares reconstructs SOME key: a wrong share gives a wrong
// key, not an error. So a tenant's key is taken only when it opens something
// the tenant already has, and every combination of shares is tried before the
// key counts as unreadable.

// ErrKeyDoesNotFit means enough vaults answered, and no combination of their
// shares gives the tenant's key.
var ErrKeyDoesNotFit = errors.New("vaultmek: the vaults' shares give no key that opens the tenant's content")

const (
	// shareTimeout bounds one vault, so a dead one cannot hold a key back.
	shareTimeout = 20 * time.Second
	// stragglerWait is how long the vaults not yet heard are waited for once
	// the key is found, only to name one whose share is wrong.
	stragglerWait = 3 * time.Second
)

// LoadFitting is Load for a key the tenant already uses: the key is accepted
// only when fits says it opens the tenant's content, and shares from all the
// vaults are tried for it. A key held in memory passed that test, or was read
// back when it was made.
func (c *Client) LoadFitting(ctx context.Context, ref Ref, fits func(mek []byte) bool) ([]byte, error) {
	return c.load(ctx, ref, fits)
}

type gotShare struct {
	ep  string
	sh  *vsdk.Share
	err error
}

// loadFitting asks every vault at once and returns the first key that fits.
func (c *Client) loadFitting(ctx context.Context, ref Ref, attToken string, needed int, fits func([]byte) bool) ([]byte, error) {
	read := c.readShare
	if c.shareReader != nil {
		read = c.shareReader
	}
	sctx, cancel := context.WithTimeout(ctx, shareTimeout)
	defer cancel()
	answers := make(chan gotShare, len(ref.Endpoints))
	for _, ep := range ref.Endpoints {
		go func() {
			sh, err := read(sctx, ep, ref, attToken)
			answers <- gotShare{ep, sh, err}
		}()
	}

	var got []gotShare
	var shares []*vsdk.Share
	var mek []byte
	var lastErr error
	var straggler <-chan time.Time
wait:
	for range ref.Endpoints {
		select {
		case a := <-answers:
			if a.err == nil && (a.sh == nil || a.sh.X == 0) {
				a.err = errors.New("no usable share")
			}
			if a.err != nil {
				log.Printf("vaultmek: %s: %s: %v", ref.Handle, a.ep, a.err)
				// A measurement change is what the owner can act on, so it is
				// the error to report whatever the other vaults say.
				if !PrincipalMismatch(lastErr) {
					lastErr = a.err
				}
				continue
			}
			got = append(got, a)
			shares = append(shares, a.sh)
			if mek == nil {
				if mek, _ = findKey(shares, needed, fits); mek != nil {
					straggler = time.After(stragglerWait)
				}
			}
		case <-straggler:
			break wait
		case <-sctx.Done():
			if lastErr == nil {
				lastErr = sctx.Err()
			}
			break wait
		}
	}
	if mek == nil {
		if distinct(shares) < needed {
			return nil, fmt.Errorf("vaultmek: only %d/%d shares recovered for %s: %v", distinct(shares), needed, ref.Handle, lastErr)
		}
		if PrincipalMismatch(lastErr) {
			// Approving the measurement gives the shares that are missing, so
			// the owner has to hear of it.
			return nil, fmt.Errorf("%w (%s, %d of %d vaults answered): %w", ErrKeyDoesNotFit, ref.Handle, len(got), len(ref.Endpoints), lastErr)
		}
		return nil, fmt.Errorf("%w (%s, %d of %d vaults answered)", ErrKeyDoesNotFit, ref.Handle, len(got), len(ref.Endpoints))
	}
	_, good := findKey(shares, needed, func(k []byte) bool { return subtle.ConstantTimeCompare(k, mek) == 1 })
	for _, a := range got {
		if !belongs(a.sh, good, mek) {
			log.Printf("vaultmek: %s: the share of %s is not a share of this key", ref.Handle, a.ep)
		}
	}
	return mek, nil
}

// findKey tries every set of `needed` shares with different numbers and
// returns the first key that fits, with the set that gave it.
func findKey(shares []*vsdk.Share, needed int, fits func([]byte) bool) ([]byte, []*vsdk.Share) {
	if needed <= 0 {
		return nil, nil
	}
	var pick func(from int, set []*vsdk.Share) ([]byte, []*vsdk.Share)
	pick = func(from int, set []*vsdk.Share) ([]byte, []*vsdk.Share) {
		if len(set) == needed {
			if mek, err := vsdk.ShamirReconstruct(set); err == nil && fits(mek) {
				return mek, set
			}
			return nil, nil
		}
		for i := from; i < len(shares); i++ {
			if shares[i] == nil || shares[i].X == 0 || hasNumber(set, shares[i].X) {
				continue
			}
			if mek, good := pick(i+1, append(set[:len(set):len(set)], shares[i])); mek != nil {
				return mek, good
			}
		}
		return nil, nil
	}
	return pick(0, nil)
}

// belongs reports whether sh is a share of mek: with the others of a set that
// gives mek, it gives mek too.
func belongs(sh *vsdk.Share, good []*vsdk.Share, mek []byte) bool {
	if sh == nil || sh.X == 0 || len(good) == 0 {
		return false
	}
	set := []*vsdk.Share{sh}
	for _, g := range good {
		if len(set) < len(good) && g.X != sh.X {
			set = append(set, g)
		}
	}
	got, err := vsdk.ShamirReconstruct(set)
	return err == nil && subtle.ConstantTimeCompare(got, mek) == 1
}

func hasNumber(set []*vsdk.Share, x byte) bool {
	for _, s := range set {
		if s.X == x {
			return true
		}
	}
	return false
}

func distinct(shares []*vsdk.Share) int {
	seen := map[byte]bool{}
	for _, s := range shares {
		seen[s.X] = true
	}
	return len(seen)
}
