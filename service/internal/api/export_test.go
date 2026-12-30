package api

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Privasys/drive/service/internal/objectstore"
	"github.com/Privasys/drive/service/internal/store"
)

const exportPassword = "Abcdefgh12345678"

// lockedBuffer collects the log while the server still writes to it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type exportFixture struct {
	url    string
	tenant string
	srv    *Server
	logs   *lockedBuffer
}

func newExportFixture(t *testing.T) *exportFixture {
	t.Helper()
	ts, srv := newTestServer(t)
	f := &exportFixture{url: ts.URL, srv: srv, logs: &lockedBuffer{}}
	old := log.Writer()
	log.SetOutput(f.logs)
	t.Cleanup(func() { log.SetOutput(old) })
	tenant := &store.Tenant{Kind: "user", Name: "x"}
	if err := srv.Store.CreateTenant(context.Background(), tenant, "user-1"); err != nil {
		t.Fatal(err)
	}
	f.tenant = tenant.ID
	uploadFileForSweep(t, ts, f.tenant, "secret-plans.txt", "the content of the file")
	return f
}

// export returns the status and the body, and the error of a broken answer.
func (f *exportFixture) export(t *testing.T, auth, body string) (int, []byte, error) {
	t.Helper()
	// A plain io.Reader: the length is unknown, as from a streaming client.
	req, err := http.NewRequest("POST", f.url+"/v1/tenants/"+f.tenant+"/exports", io.MultiReader(strings.NewReader(body)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", auth)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, b, err
}

func (f *exportFixture) lastAudit(t *testing.T) string {
	t.Helper()
	rows, err := f.srv.Store.ListAudit(context.Background(), f.tenant, 0, 0)
	if err != nil || len(rows) == 0 {
		t.Fatalf("audit: %v, %d rows", err, len(rows))
	}
	last := rows[len(rows)-1]
	return last.Event + " " + last.Actor + " " + last.Detail
}

func TestEncryptedExport(t *testing.T) {
	f := newExportFixture(t)
	status, b, err := f.export(t, devAuth, `{"mode":"encrypted","password":"`+exportPassword+`"}`)
	if err != nil || status != 200 {
		t.Fatalf("export: %d %v %s", status, err, b)
	}
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	if len(zr.File) != 1 || zr.File[0].Name != "drive-export.zip" || zr.File[0].Flags&1 == 0 {
		t.Fatalf("outer archive: %d entries", len(zr.File))
	}
	for _, hidden := range []string{"secret-plans", "manifest.json", "the content", f.tenant} {
		if bytes.Contains(b, []byte(hidden)) {
			t.Errorf("%q shows without the password", hidden)
		}
	}
	audit := f.lastAudit(t)
	if !strings.HasPrefix(audit, "drive_exported user-1 mode=encrypted entries=1 bytes=") || !strings.HasSuffix(audit, "complete=true") {
		t.Errorf("activity: %s", audit)
	}
	if strings.Contains(audit+f.logs.String(), exportPassword) {
		t.Error("the password was written down")
	}

	tool := ""
	for _, n := range []string{os.Getenv("SEVENZIP"), "7z", "7zz", "7za"} {
		if p, err := exec.LookPath(n); n != "" && err == nil {
			tool = p
			break
		}
	}
	if tool == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("7-Zip is not installed on the runner")
		}
		t.Skip("7-Zip not found; set SEVENZIP to its path")
	}
	name := filepath.Join(t.TempDir(), "e.zip")
	if err := os.WriteFile(name, b, 0o600); err != nil {
		t.Fatal(err)
	}
	inner, err := exec.Command(tool, "x", "-so", "-p"+exportPassword, name).Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := zipContent(t, inner, "files/secret-plans.txt"); got != "the content of the file" {
		t.Fatalf("restored %q", got)
	}
}

func zipContent(t *testing.T, b []byte, name string) string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	rc, err := zr.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	return string(got)
}

func TestReadableExport(t *testing.T) {
	f := newExportFixture(t)
	for _, body := range []string{"", "{}", `{"mode":"plaintext"}`} {
		status, b, err := f.export(t, devAuth, body)
		if err != nil || status != 200 || zipContent(t, b, "files/secret-plans.txt") != "the content of the file" {
			t.Fatalf("%q: %d %v", body, status, err)
		}
	}
}

// Whoever asked for protection never gets a file without it.
func TestExportRefusesWhatItCannotHonour(t *testing.T) {
	f := newExportFixture(t)
	for _, c := range []struct{ body, says string }{
		{`{"mode":"ciphertext"}`, "encrypted"},
		{`{"mode":"zip"}`, "mode must be"},
		{`{"mode":"encrypted"}`, "at least 16"},
		{`{"mode":"encrypted","password":"tooshort"}`, "at least 16"},
		{`{"mode":"encrypted","password":"aaaaaaaaaaaaaaaaaaaaaaa"}`, "too few"},
		{`{"password":"` + exportPassword + `"}`, "needs mode"},
		{`{"mode":"encrypted","password":"` + exportPassword, "not valid JSON"},
	} {
		status, b, _ := f.export(t, devAuth, c.body)
		if status != 400 || !strings.Contains(string(b), c.says) || strings.Contains(string(b), exportPassword) {
			t.Errorf("%s: %d %s", c.body, status, b)
		}
	}
	if status, _, _ := f.export(t, "Bearer dev:stranger:s@x", `{"mode":"encrypted","password":"`+exportPassword+`"}`); status != 403 {
		t.Errorf("a stranger's export: %d", status)
	}
}

// failingStore stops answering after a number of reads.
type failingStore struct {
	objectstore.Backend
	left atomic.Int64
}

func (s *failingStore) GetChunk(ctx context.Context, key string) (io.ReadCloser, error) {
	if s.left.Add(-1) < 0 {
		return nil, errors.New("storage is gone")
	}
	return s.Backend.GetChunk(ctx, key)
}

func TestFailedExportNeverPassesForAWholeOne(t *testing.T) {
	f := newExportFixture(t)
	bk := &failingStore{Backend: f.srv.Backend}
	f.srv.Backend = bk
	for _, reads := range []int64{0, 1} {
		for _, body := range []string{"", `{"mode":"encrypted","password":"` + exportPassword + `"}`} {
			bk.left.Store(reads)
			_, b, err := f.export(t, devAuth, body)
			if err == nil {
				t.Errorf("reads=%d %s: the answer ended normally", reads, body)
			}
			if _, zerr := zip.NewReader(bytes.NewReader(b), int64(len(b))); zerr == nil {
				t.Errorf("reads=%d %s: the short archive opens", reads, body)
			}
			if a := f.lastAudit(t); !strings.HasSuffix(a, "complete=false") {
				t.Errorf("activity: %s", a)
			}
		}
	}
	bk.left.Store(0)
	kids, err := f.srv.Store.ListChildren(context.Background(), f.tenant, "")
	if err != nil || len(kids) != 1 {
		t.Fatal(err)
	}
	req := authedReq(t, "POST", f.url+"/v1/tenants/"+f.tenant+"/download.zip", fmt.Sprintf(`{"node_ids":["%s"]}`, kids[0].ID))
	if resp, err := http.DefaultClient.Do(req); err == nil {
		_, err = io.ReadAll(resp.Body)
		resp.Body.Close()
		if err == nil {
			t.Error("a failed download ended normally")
		}
	}
	if out := f.logs.String(); strings.Contains(out, "secret-plans") || strings.Contains(out, exportPassword) {
		t.Errorf("the log names a file or the password: %s", out)
	}
}
