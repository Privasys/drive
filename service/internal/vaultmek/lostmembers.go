package vaultmek

import (
	"errors"
	"fmt"
	"strings"
)

// ErrLostNotMember means a member named as lost is not one of the key's.
var ErrLostNotMember = errors.New("vaultmek: a member named as lost is not one of this key's vaults")

// ErrTooFewCovered means that, once the lost members are left out, too few
// remain for the approval: at least max(threshold, 2), and more than half of
// the key's members.
var ErrTooFewCovered = errors.New("vaultmek: too few of this key's vaults remain once the lost ones are left out")

// Leaving splits endpoints into those that stay and those that lost names.
func Leaving(endpoints, lost []string) (stay, gone []string) {
	marked := map[string]bool{}
	for _, ep := range lost {
		marked[strings.TrimSpace(ep)] = true
	}
	for _, ep := range endpoints {
		if marked[strings.TrimSpace(ep)] {
			gone = append(gone, ep)
		} else {
			stay = append(stay, ep)
		}
	}
	return stay, gone
}

// WithoutLost returns the key's ref with the members the platform marks as
// lost left out, for a measurement approval or a renewal that must not wait on
// a vault that is gone. lost names endpoints exactly as the ref holds them.
// Nothing is inferred from a failed dial: a member not named here is still
// dialled, and still fails the approval if it does not answer. The members that remain
// must be at least max(threshold, 2) and a strict majority of the key's
// distinct members, or the approval is refused.
func WithoutLost(ref Ref, lost []string) (Ref, []string, error) {
	if len(lost) == 0 {
		return ref, nil, nil
	}
	all := map[string]bool{}
	for _, ep := range ref.Endpoints {
		all[strings.TrimSpace(ep)] = true
	}
	gone := map[string]bool{}
	for _, ep := range lost {
		ep = strings.TrimSpace(ep)
		if !all[ep] {
			return Ref{}, nil, fmt.Errorf("%w: %s", ErrLostNotMember, ep)
		}
		gone[ep] = true
	}
	var covered, left []string
	seen := map[string]bool{}
	for _, ep := range ref.Endpoints {
		ep = strings.TrimSpace(ep)
		if seen[ep] {
			continue
		}
		seen[ep] = true
		if gone[ep] {
			left = append(left, ep)
		} else {
			covered = append(covered, ep)
		}
	}
	need := ref.Threshold
	if need < 2 {
		need = 2
	}
	if len(covered) < need || 2*len(covered) <= len(seen) {
		return Ref{}, nil, fmt.Errorf("%w: %d of %d remain, %d needed and more than half", ErrTooFewCovered, len(covered), len(seen), need)
	}
	out := ref
	out.Endpoints = covered
	return out, left, nil
}
