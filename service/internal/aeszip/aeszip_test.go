package aeszip

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const goodPassword = `Tq7 "vK2mZx$9'pLw`

func seal(t *testing.T, content []byte, piece int) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := NewWriter(&out, "inner.zip", goodPassword, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for rest := content; len(rest) > 0; {
		n := min(piece, len(rest))
		if _, err := w.Write(rest[:n]); err != nil {
			t.Fatal(err)
		}
		rest = rest[n:]
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// open reads the archive from the format's description, sharing no code with
// the writer.
func open(archive []byte, password string) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, err
	}
	f := zr.File[0]
	if f.Method != 99 || f.Flags&1 == 0 || f.CRC32 != 0 {
		return nil, errors.New("not an AE-2 entry")
	}
	rc, err := f.OpenRaw()
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(rc)
	if err != nil {
		return nil, err
	}
	keys, _ := pbkdf2.Key(sha1.New, password, raw[:16], 1000, 66)
	if !bytes.Equal(raw[16:18], keys[64:]) {
		return nil, errors.New("wrong password")
	}
	ct, tag := raw[18:len(raw)-10], raw[len(raw)-10:]
	mac := hmac.New(sha1.New, keys[32:64])
	mac.Write(ct)
	if !hmac.Equal(mac.Sum(nil)[:10], tag) {
		return nil, errors.New("altered")
	}
	block, _ := aes.NewCipher(keys[:32])
	pt := make([]byte, len(ct))
	for i := range ct {
		var in, pad [16]byte
		binary.LittleEndian.PutUint64(in[:], uint64(i/16+1))
		block.Encrypt(pad[:], in[:])
		pt[i] = ct[i] ^ pad[i%16]
	}
	if uint64(len(pt)) != f.UncompressedSize64 {
		return nil, errors.New("size")
	}
	return pt, nil
}

func content(n int) []byte {
	b := make([]byte, n)
	r := rand.NewChaCha8([32]byte{1})
	_, _ = r.Read(b)
	return b
}

func TestRoundTrip(t *testing.T) {
	for _, c := range []struct{ size, piece int }{
		{0, 1}, {1, 1}, {15, 4}, {16, 16}, {17, 5}, {1000, 7}, {200_000, 65_537}, {200_000, 200_000},
	} {
		want := content(c.size)
		got, err := open(seal(t, want, c.piece), goodPassword)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%d bytes in pieces of %d: %v", c.size, c.piece, err)
		}
	}
}

func TestWrongPasswordAndAlteredBytes(t *testing.T) {
	a := seal(t, content(5000), 5000)
	if _, err := open(a, goodPassword+"x"); err == nil {
		t.Fatal("a wrong password opened the archive")
	}
	a[len(a)/2] ^= 1
	if _, err := open(a, goodPassword); err == nil || err.Error() != "altered" {
		t.Fatalf("an altered archive: %v", err)
	}
}

func TestEveryArchiveHasItsOwnSalt(t *testing.T) {
	a, b := seal(t, content(100), 100), seal(t, content(100), 100)
	if bytes.Equal(a, b) {
		t.Fatal("two archives of the same content are equal")
	}
}

func TestUnclosedArchiveDoesNotOpen(t *testing.T) {
	var out bytes.Buffer
	w, _ := NewWriter(&out, "inner.zip", goodPassword, time.Now())
	_, _ = w.Write(content(100_000))
	if _, err := zip.NewReader(bytes.NewReader(out.Bytes()), int64(out.Len())); err == nil {
		t.Fatal("an unfinished archive opened")
	}
}

func TestCheckPassword(t *testing.T) {
	for _, p := range []string{"", "short", "123456789012345", "aaaaaaaaaaaaaaaaaaaa", "abcabcabcabcabcabc",
		"motdepasse-très-long-ici", "tab\tinside-the-password", strings.Repeat("abcdefghij", 10)} {
		err := CheckPassword(p)
		if !errors.Is(err, ErrPassword) {
			t.Errorf("%q accepted", p)
		} else if p != "" && strings.Contains(err.Error(), p) {
			t.Errorf("the refusal repeats the password: %v", err)
		}
		if _, err := NewWriter(io.Discard, "x", p, time.Now()); err == nil {
			t.Errorf("NewWriter took %q", p)
		}
	}
	for _, p := range []string{goodPassword, "abcdefgh12345678", strings.Repeat("abcdefghi", 11)} {
		if err := CheckPassword(p); err != nil {
			t.Errorf("%q refused: %v", p, err)
		}
	}
}

// sevenZip is the real tool people will use. CI must have it.
func sevenZip(t *testing.T) string {
	t.Helper()
	for _, name := range []string{os.Getenv("SEVENZIP"), "7z", "7zz", "7za"} {
		if name == "" {
			continue
		}
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	if os.Getenv("CI") != "" {
		t.Fatal("7-Zip is not installed on the runner")
	}
	t.Skip("7-Zip not found; set SEVENZIP to its path")
	return ""
}

func TestSevenZipOpensIt(t *testing.T) {
	tool := sevenZip(t)
	dir := t.TempDir()
	want := content(300_000)
	good, bad := filepath.Join(dir, "good.zip"), filepath.Join(dir, "bad.zip")
	const plain = "Abcdefgh12345678" // no quoting to go wrong on a command line
	var simple bytes.Buffer
	w, err := NewWriter(&simple, "inner.zip", plain, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(want)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(good, simple.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	altered := bytes.Clone(simple.Bytes())
	altered[len(altered)/2] ^= 1
	if err := os.WriteFile(bad, altered, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := exec.Command(tool, "x", "-so", "-p"+plain, good).Output()
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("7-Zip: %v, %d bytes of %d", err, len(got), len(want))
	}
	if out, err := exec.Command(tool, "t", "-pAbcdefgh12345679", good).CombinedOutput(); err == nil {
		t.Fatalf("7-Zip took a wrong password: %s", out)
	}
	if out, err := exec.Command(tool, "t", "-p"+plain, bad).CombinedOutput(); err == nil {
		t.Fatalf("7-Zip took an altered archive: %s", out)
	}
}

// TestSevenZipOpensMoreThan4GB covers the 64-bit sizes. It writes 4.1 GB, so
// it runs only when asked: DRIVE_BIG_ZIP=1.
func TestSevenZipOpensMoreThan4GB(t *testing.T) {
	if os.Getenv("DRIVE_BIG_ZIP") == "" {
		t.Skip("set DRIVE_BIG_ZIP=1")
	}
	tool := sevenZip(t)
	name := filepath.Join(t.TempDir(), "big.zip")
	f, err := os.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	const plain = "Abcdefgh12345678"
	w, err := NewWriter(f, "inner.zip", plain, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	block, blocks := content(1<<20), 4200
	for range blocks {
		if _, err := w.Write(block); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil { // Windows lets nobody else read it while open
		t.Fatal(err)
	}
	zr, err := zip.OpenReader(name)
	if err != nil {
		t.Fatal(err)
	}
	size := zr.File[0].UncompressedSize64
	zr.Close()
	if size != uint64(blocks)<<20 {
		t.Fatalf("size %d", size)
	}
	if out, err := exec.Command(tool, "t", "-p"+plain, name).CombinedOutput(); err != nil {
		t.Fatalf("7-Zip: %v %s", err, out)
	}
}

func BenchmarkWrite(b *testing.B) {
	w, _ := NewWriter(io.Discard, "x", goodPassword, time.Now())
	p := content(1 << 20)
	b.SetBytes(int64(len(p)))
	for b.Loop() {
		_, _ = w.Write(p)
	}
}
