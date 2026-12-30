package vaultmek

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"strings"

	vsdk "github.com/Privasys/enclave-vaults-client/go/vault"
)

// A key is committed to only when EVERY one of its vaults gives back a share
// of it. Two shares prove two vaults: a bad share elsewhere would show only on
// the day one of those two is gone.

// readAll asks every vault of the key for its share, with one bounded wait.
// The answers are in the order of the ref's endpoints.
func (c *Client) readAll(ctx context.Context, ref Ref, attToken string) []gotShare {
	read := c.readShare
	if c.shareReader != nil {
		read = c.shareReader
	}
	sctx, cancel := context.WithTimeout(ctx, shareTimeout)
	defer cancel()
	type numbered struct {
		i int
		gotShare
	}
	answers := make(chan numbered, len(ref.Endpoints))
	out := make([]gotShare, len(ref.Endpoints))
	for i, ep := range ref.Endpoints {
		out[i] = gotShare{ep: ep, err: context.DeadlineExceeded}
		go func() {
			sh, err := read(sctx, ep, ref, attToken)
			if err == nil && (sh == nil || sh.X == 0) {
				err = errors.New("no usable share")
			}
			answers <- numbered{i, gotShare{ep, sh, err}}
		}()
	}
	for range ref.Endpoints {
		select {
		case a := <-answers:
			out[a.i] = a.gotShare
		case <-sctx.Done():
			return out
		}
	}
	return out
}

// needed is how many shares make the key.
func (r Ref) needed() int {
	if r.Threshold > 0 {
		return r.Threshold
	}
	return (len(r.Endpoints) + 1) / 2
}

// readBack returns the key every vault holds a share of, or says which vault
// does not. held, when known, is the key it has to be.
func readBack(ref Ref, answers []gotShare, held []byte) ([]byte, error) {
	var shares []*vsdk.Share
	var missing error
	for _, a := range answers {
		if a.err != nil {
			// The owner can act on a refused measurement, so it is named
			// before any other failure.
			if missing == nil || (PrincipalMismatch(a.err) && !PrincipalMismatch(missing)) {
				missing = fmt.Errorf("vaultmek: %s: %s gives no share back: %w", ref.Handle, a.ep, a.err)
			}
			continue
		}
		shares = append(shares, a.sh)
	}
	if missing != nil {
		return nil, missing
	}
	mek, good := findKey(shares, ref.needed(), func(k []byte) bool {
		return held == nil || subtle.ConstantTimeCompare(k, held) == 1
	})
	if mek == nil {
		if held != nil {
			return nil, fmt.Errorf("vaultmek: the vaults' key at %s is not the one in use", ref.Handle)
		}
		return nil, fmt.Errorf("vaultmek: the shares of %s give no key", ref.Handle)
	}
	seen := map[byte]bool{}
	for _, a := range answers {
		if !belongs(a.sh, good, mek) {
			return nil, fmt.Errorf("vaultmek: %s: the vaults do not hold shares of one key (%s differs)", ref.Handle, a.ep)
		}
		if seen[a.sh.X] {
			return nil, fmt.Errorf("vaultmek: %s: %s holds the same share as another vault", ref.Handle, a.ep)
		}
		seen[a.sh.X] = true
	}
	return mek, nil
}

// vaultKeyNotFound is the vault's answer for a handle it holds no key at. A
// renewal looks for it on every vault before it writes: with any other text
// here than the vault's, no key would be renewed.
const vaultKeyNotFound = "key not found"

// keyNotFound reports the vault's own answer that it holds no such key.
func keyNotFound(err error) bool {
	var ve *vsdk.ErrVaultError
	return errors.As(err, &ve) && strings.TrimSpace(ve.Message) == vaultKeyNotFound
}

// vaultKeyDeleted begins the vault's answer, to a key's own principals only,
// for a deleted key. The vault takes nothing at that handle before the key's
// original expiry.
const vaultKeyDeleted = "key deleted at "

// keyDeleted reports the vault's own answer that the key there was deleted.
func keyDeleted(err error) bool {
	var ve *vsdk.ErrVaultError
	return errors.As(err, &ve) && strings.HasPrefix(ve.Message, vaultKeyDeleted)
}

// errGenerationBlocked marks a generation no renewal can use: shares were read
// there that do not fit the key or its policy, or a vault says that its key
// there was deleted.
// Any other error of a vault, or its silence, is never taken for that.
var errGenerationBlocked = errors.New("this generation cannot be used")

// maxBlockedGenerations is how many such generations one renewal passes over.
const maxBlockedGenerations = 3

// finishShares puts a share of mek on every vault of ref that holds none, and
// returns how many already held one. An earlier attempt may have reached some
// of the vaults only (one was down, or Drive stopped): mek is known, so the
// missing shares follow from it and the ones already there. Without this the
// handle would stay half made, and the tenant's key could never be renewed
// again. Shares already there are never replaced, and one that is not of mek
// stops it. It looks before it writes: a fresh split written next to older
// shares would not fit them.
//
// The caller allows one attempt at a time per key. Two at once could each
// write shares of a different split, which nothing here can repair; the read
// back would refuse them.
func (c *Client) finishShares(ctx context.Context, b Bundle, ref Ref, mek []byte) (int, error) {
	answers := c.readAll(ctx, ref, b.AttToken)
	var have []*vsdk.Share
	var holders, missing []string
	deleted := ""
	for _, a := range answers {
		switch {
		case a.err == nil:
			have, holders = append(have, a.sh), append(holders, a.ep)
		case keyNotFound(a.err):
			missing = append(missing, a.ep)
		case keyDeleted(a.err):
			deleted = a.ep
		default:
			// Without a definite answer from every vault nothing is decided.
			return 0, fmt.Errorf("vaultmek: %s: %s: %w", ref.Handle, a.ep, a.err)
		}
	}
	if deleted != "" {
		return 0, fmt.Errorf("vaultmek: %s: %w: deleted on %s", ref.Handle, errGenerationBlocked, deleted)
	}
	renewal, err := c.renewalOf(ctx, b, mek)
	if err != nil {
		return 0, err
	}
	if renewal != nil {
		// Shares made earlier hold the policy of their own creation, and a
		// key that carries its policy must hold it on every vault.
		for _, ep := range holders {
			p, v, err := c.policyAt(ctx, ep, ref, b.AttToken)
			if err != nil {
				return 0, err
			}
			if v != renewal.PolicyVersion || !bytes.Equal(p, renewal.Policy) {
				return 0, fmt.Errorf("vaultmek: %s: %w: %s holds a share with another policy", ref.Handle, errGenerationBlocked, ep)
			}
		}
	}
	all, err := completeShares(mek, have, ref.needed(), len(ref.Endpoints))
	if err != nil {
		return 0, fmt.Errorf("vaultmek: %s: %w", ref.Handle, err)
	}
	if len(missing) == 0 {
		return len(have), nil
	}
	create := c.createShare
	if c.shareCreator != nil {
		create = c.shareCreator
	}
	for i, ep := range missing {
		if err := create(ctx, b, ref.Handle, ep, all[len(have)+i], renewal); err != nil {
			return 0, err
		}
	}
	if len(have) > 0 {
		log.Printf("vaultmek: %s: %d missing shares of an interrupted creation added", ref.Handle, len(missing))
	}
	return len(have), nil
}

// completeShares returns have followed by the shares that are missing to make
// `total` of mek, numbered 1 to total.
func completeShares(mek []byte, have []*vsdk.Share, needed, total int) ([]*vsdk.Share, error) {
	if needed < 2 || total < needed || len(have) > total {
		return nil, errors.New("not a set of shares")
	}
	for i, s := range have {
		if s == nil || s.X == 0 || int(s.X) > total || len(s.Data) != len(mek) || hasNumber(have[:i], s.X) {
			return nil, fmt.Errorf("%w: a share already there is not one of this set", errGenerationBlocked)
		}
	}
	// The key is the polynomial's value at 0, so it counts as one point.
	points := []*vsdk.Share{{X: 0, Data: mek}}
	out := append([]*vsdk.Share(nil), have...)
	for _, s := range have {
		if len(points) < needed {
			points = append(points, s)
			continue
		}
		at, err := valueAt(points, s.X)
		if err != nil {
			return nil, err
		}
		if subtle.ConstantTimeCompare(at, s.Data) != 1 {
			return nil, fmt.Errorf("%w: the shares already there are not of the key in use", errGenerationBlocked)
		}
	}
	for x := 1; x <= total; x++ {
		if hasNumber(have, byte(x)) {
			continue
		}
		s := &vsdk.Share{X: byte(x)}
		if len(points) < needed {
			// Still free to choose: as random as in a new split.
			s.Data = make([]byte, len(mek))
			if _, err := rand.Read(s.Data); err != nil {
				return nil, err
			}
			points = append(points, s)
		} else {
			at, err := valueAt(points, s.X)
			if err != nil {
				return nil, err
			}
			s.Data = at
		}
		out = append(out, s)
	}
	return out, nil
}

// valueAt evaluates at x the polynomial through points. Addition in GF(256) is
// XOR, so moving every number by x moves the value at x to 0, which is what
// ShamirReconstruct returns.
func valueAt(points []*vsdk.Share, x byte) ([]byte, error) {
	moved := make([]*vsdk.Share, len(points))
	for i, p := range points {
		moved[i] = &vsdk.Share{X: p.X ^ x, Data: p.Data}
	}
	return vsdk.ShamirReconstruct(moved)
}
