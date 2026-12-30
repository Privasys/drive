// Package aeszip writes a password-protected ZIP that ordinary tools open:
// the WinZip AES format (AE-2, AES-256), as 7-Zip, WinZip and libarchive read
// it. It writes one entry, as a stream.
//
// What the format gives and does not give:
//
//   - The content is encrypted (AES-256-CTR) and authenticated (HMAC-SHA1,
//     80 bits). Entry names are NOT hidden, which is why Drive puts its whole
//     export inside as a single entry with a neutral name.
//   - The key comes from the password through PBKDF2-HMAC-SHA1 with 1000
//     rounds: fixed by the format, and cheap to guess against. The password
//     itself has to be strong, hence CheckPassword.
//
// Format: https://www.winzip.com/en/support/aes-encryption/
package aeszip

import (
	"archive/zip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"time"
)

const (
	saltSize   = 16 // AES-256
	keySize    = 32
	verifySize = 2
	macSize    = 10
	iterations = 1000 // fixed by the format

	methodAES     = 99
	flagEncrypted = 0x1
	flagStreamed  = 0x8 // sizes follow the data

	// MinPassword is the shortest password taken.
	MinPassword = 16
	maxPassword = 99 // WinZip's own limit
	minDistinct = 8
)

// ErrPassword wraps every refusal of a password.
var ErrPassword = errors.New("export password")

// CheckPassword refuses what the format cannot protect, or what tools would
// read differently: printable ASCII only, since each encodes the rest its own
// way.
func CheckPassword(p string) error {
	if len(p) < MinPassword {
		return fmt.Errorf("%w: use at least %d characters; four or five random words work well", ErrPassword, MinPassword)
	}
	if len(p) > maxPassword {
		return fmt.Errorf("%w: use at most %d characters", ErrPassword, maxPassword)
	}
	seen := map[byte]bool{}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] > 0x7e {
			return fmt.Errorf("%w: use only unaccented letters, digits, spaces and common symbols, which every zip tool reads the same way", ErrPassword)
		}
		seen[p[i]] = true
	}
	if len(seen) < minDistinct {
		return fmt.Errorf("%w: it repeats too few characters to be safe", ErrPassword)
	}
	return nil
}

// Writer is an open archive with its one entry.
type Writer struct {
	zw     *zip.Writer
	fh     *zip.FileHeader
	out    io.Writer // the raw entry
	stream *ctr
	mac    hash.Hash
	plain  uint64
	buf    []byte
}

// NewWriter starts an archive on out holding one encrypted entry called name,
// and returns a writer for that entry's content. Close completes the archive;
// without it the archive does not open, which is how a failed export must be
// left.
func NewWriter(out io.Writer, name, password string, modified time.Time) (*Writer, error) {
	if err := CheckPassword(password); err != nil {
		return nil, err
	}
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	keys, err := pbkdf2.Key(sha1.New, password, salt, iterations, 2*keySize+verifySize)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(keys[:keySize])
	if err != nil {
		return nil, err
	}
	// The AES extra field: AE-2, vendor "AE", AES-256, content stored.
	extra := []byte{0x01, 0x99, 7, 0, 2, 0, 'A', 'E', 3, 0, 0}
	w := &Writer{
		zw: zip.NewWriter(out),
		fh: &zip.FileHeader{
			Name: name, Method: methodAES, Flags: flagEncrypted | flagStreamed,
			Extra: extra, Modified: modified.UTC(), ReaderVersion: 51, CreatorVersion: 51,
		},
		stream: newCTR(block),
		mac:    hmac.New(sha1.New, keys[keySize:2*keySize]),
		buf:    make([]byte, 64<<10),
	}
	if w.out, err = w.zw.CreateRaw(w.fh); err != nil {
		return nil, err
	}
	if _, err := w.out.Write(append(salt, keys[2*keySize:]...)); err != nil {
		return nil, err
	}
	return w, nil
}

// Write encrypts p into the entry.
func (w *Writer) Write(p []byte) (int, error) {
	done := 0
	for len(p) > 0 {
		n := min(len(p), len(w.buf))
		ct := w.buf[:n]
		w.stream.XORKeyStream(ct, p[:n])
		w.mac.Write(ct)
		if _, err := w.out.Write(ct); err != nil {
			return done, err
		}
		w.plain += uint64(n)
		done += n
		p = p[n:]
	}
	return done, nil
}

// Close authenticates the entry and completes the archive.
func (w *Writer) Close() error {
	if _, err := w.out.Write(w.mac.Sum(nil)[:macSize]); err != nil {
		return err
	}
	// The sizes are known only now. archive/zip reads them back from the
	// header when it writes the data descriptor and the directory. AE-2
	// leaves the CRC at zero: the MAC is the integrity check.
	w.fh.UncompressedSize64 = w.plain
	w.fh.CompressedSize64 = w.plain + saltSize + verifySize + macSize
	w.fh.UncompressedSize = uint32(min(w.fh.UncompressedSize64, math.MaxUint32))
	w.fh.CompressedSize = uint32(min(w.fh.CompressedSize64, math.MaxUint32))
	return w.zw.Close()
}

// ctr is AES-CTR as the format has it: a little-endian counter from 1.
type ctr struct {
	block   cipher.Block
	counter uint64
	in, pad [aes.BlockSize]byte
	used    int
}

func newCTR(b cipher.Block) *ctr { return &ctr{block: b, used: aes.BlockSize} }

func (c *ctr) XORKeyStream(dst, src []byte) {
	for len(src) > 0 {
		if c.used == aes.BlockSize {
			c.counter++
			binary.LittleEndian.PutUint64(c.in[:], c.counter)
			c.block.Encrypt(c.pad[:], c.in[:])
			c.used = 0
		}
		n := subtle.XORBytes(dst, src, c.pad[c.used:])
		c.used += n
		dst, src = dst[n:], src[n:]
	}
}
