package vaultmek

import (
	"context"
	"testing"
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
