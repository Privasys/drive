package main

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/Privasys/drive/service/internal/store"
)

// A first boot makes the instance key and later boots read it. When the key
// file is gone from a disk a Drive already used, Drive refuses to start and
// makes no new key.
func TestAMissingInstanceKeyIsNotReplacedOnAUsedDisk(t *testing.T) {
	t.Setenv("DRIVE_MEK_HEX", "")
	dir := t.TempDir()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	defer db.Close()
	st, err := store.New(db, store.DialectSQLite)
	if err != nil {
		t.Fatal(err)
	}
	load := func() ([]byte, error) {
		return loadMEK("", dir, false, func() (bool, error) { return holdsData(st, dir) })
	}
	first, err := load()
	if err != nil || len(first) != 32 {
		t.Fatalf("first boot: %v", err)
	}
	if again, err := load(); err != nil || !bytes.Equal(first, again) {
		t.Fatalf("restart: %v, want the same key", err)
	}
	keyFile := filepath.Join(dir, "mek")
	gone := func(what string) {
		t.Helper()
		_ = os.Remove(keyFile)
		if _, err := load(); err == nil || !strings.Contains(err.Error(), "already holds a Drive") {
			t.Fatalf("%s: %v, want a refusal", what, err)
		}
		if _, err := os.Stat(keyFile); !os.IsNotExist(err) {
			t.Fatalf("%s: a new key was written", what)
		}
	}
	if err := st.CreateTenant(context.Background(), &store.Tenant{Kind: store.TenantUser, Name: "n"}, "u"); err != nil {
		t.Fatal(err)
	}
	gone("a used index")
	if _, err := db.Exec(`DELETE FROM tenants`); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"mode":"sovereign"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	gone("a configured disk")

	// An unreadable configuration is named as that, and no key is made.
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"mode":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := load(); err == nil || !strings.Contains(err.Error(), "configuration is there but cannot be read") {
		t.Fatalf("an unreadable configuration: %v", err)
	}
	if _, err := os.Stat(keyFile); !os.IsNotExist(err) {
		t.Fatal("an unreadable configuration: a new key was written")
	}
}
