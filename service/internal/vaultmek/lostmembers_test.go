package vaultmek

import (
	"errors"
	"strings"
	"testing"
)

func TestWithoutLost(t *testing.T) {
	four := Ref{Endpoints: []string{"a:1", "b:1", "c:1", "d:1"}, Threshold: 2}
	for _, c := range []struct {
		name    string
		ref     Ref
		lost    []string
		covered string
		err     error
	}{
		{"none lost", four, nil, "a:1,b:1,c:1,d:1", nil},
		{"one of four lost", four, []string{"d:1"}, "a:1,b:1,c:1", nil},
		{"two of four lost", four, []string{"c:1", "d:1"}, "", ErrTooFewCovered},
		{"not a member", four, []string{"e:1"}, "", ErrLostNotMember},
		{"named twice", four, []string{"d:1", "d:1"}, "a:1,b:1,c:1", nil},
		{"threshold 3 of 4, one lost", Ref{Endpoints: four.Endpoints, Threshold: 3}, []string{"a:1"}, "b:1,c:1,d:1", nil},
		{"threshold 3 of 3, one lost", Ref{Endpoints: []string{"a:1", "b:1", "c:1"}, Threshold: 3}, []string{"a:1"}, "", ErrTooFewCovered},
		{"two of three, threshold 1", Ref{Endpoints: []string{"a:1", "b:1", "c:1"}, Threshold: 1}, []string{"a:1"}, "b:1,c:1", nil},
		{"one of two, threshold 1", Ref{Endpoints: []string{"a:1", "b:1"}, Threshold: 1}, []string{"a:1"}, "", ErrTooFewCovered},
		{"duplicate endpoints count once", Ref{Endpoints: []string{"a:1", "a:1", "b:1", "c:1"}, Threshold: 2}, []string{"c:1"}, "a:1,b:1", nil},
	} {
		got, _, err := WithoutLost(c.ref, c.lost)
		if c.err != nil {
			if !errors.Is(err, c.err) {
				t.Errorf("%s: err %v, want %v", c.name, err, c.err)
			}
			continue
		}
		if err != nil || strings.Join(got.Endpoints, ",") != c.covered {
			t.Errorf("%s: %v %v, want %s", c.name, got.Endpoints, err, c.covered)
		}
	}
}
