package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Privasys/drive/service/internal/objectstore"
)

const bucketBody = `{"mode":"sovereign","object_backend":"gcs","object_bucket":"b","object_credential":"c"%s}`

// driveOnBucket is a Drive with instance key mek whose configured bucket is
// the directory dir.
func driveOnBucket(t *testing.T, dir string, mek byte) (func(extra string) (int, string), *Server) {
	t.Helper()
	var srv *Server
	ts := newFullServer(t, func(s *Server) {
		srv = s
		s.MEK = []byte(strings.Repeat(string(rune(mek)), 32))
	})
	return func(extra string) (int, string) {
		resp, b := doJSON(t, "POST", ts.URL+"/configure", devAuth, strings.Replace(bucketBody, "%s", extra, 1))
		srv.WaitBackground()
		return resp.StatusCode, string(b)
	}, srv
}

// A first install and its restarts are never held up. A Drive that lost its
// disk is refused its old bucket, with nothing changed, unless the operator
// gives that bucket's content up.
func TestAnotherInstallsBucketIsRefused(t *testing.T) {
	dir := t.TempDir()
	reach := true
	was := openInstanceBackend
	openInstanceBackend = func(context.Context, string, string, []byte) (objectstore.Backend, error) {
		if !reach {
			return nil, errors.New("no route to the bucket")
		}
		return objectstore.NewLocal(dir)
	}
	t.Cleanup(func() { openInstanceBackend = was })

	first, srv := driveOnBucket(t, dir, 'a')
	if code, b := first(""); code != http.StatusOK || !strings.Contains(b, `"install_marker":"none"`) {
		t.Fatalf("a first install: %d %s", code, b)
	}
	bk, _ := objectstore.NewLocal(dir)
	if mark, err := srv.readInstallMarker(context.Background(), bk); err != nil || mark != srv.installMarker() {
		t.Fatalf("mark %q %v, want this install's", mark, err)
	}
	if again, _ := driveOnBucket(t, dir, 'a'); true {
		if code, b := again(""); code != http.StatusOK {
			t.Fatalf("the same install configured again: %d %s", code, b)
		}
	}

	lost, other := driveOnBucket(t, dir, 'b')
	if code, b := lost(""); code != http.StatusConflict || !strings.Contains(b, "other_install") {
		t.Fatalf("an empty disk on a used bucket: %d %s, want 409 other_install", code, b)
	}
	if other.CurrentConfig() != nil {
		t.Fatal("the refused configuration was kept")
	}
	if mark, _ := srv.readInstallMarker(context.Background(), bk); mark != srv.installMarker() {
		t.Fatal("the refusal changed the bucket")
	}
	if code, b := lost(`,"new_install":true`); code != http.StatusOK {
		t.Fatalf("giving the old install up: %d %s", code, b)
	}
	if mark, _ := srv.readInstallMarker(context.Background(), bk); mark != other.installMarker() {
		t.Fatal("the bucket is not the new install's")
	}

	// A bucket that cannot be asked holds nothing up.
	reach = false
	// The operator is told it was not checked.
	if off, _ := driveOnBucket(t, dir, 'c'); true {
		if code, b := off(""); code != http.StatusOK || !strings.Contains(b, `"install_marker":"not_checked"`) {
			t.Fatalf("an unreachable bucket: %d %s", code, b)
		}
	}
}

// silentBucket is a bucket that answers only when it is up.
type silentBucket struct {
	objectstore.Backend
	up *bool
}

func (b silentBucket) GetChunk(ctx context.Context, key string) (io.ReadCloser, error) {
	if !*b.up {
		return nil, errors.New("no answer")
	}
	return b.Backend.GetChunk(ctx, key)
}

// A bucket silent at start is asked again until it answers: then it gets this
// install's mark, or the operator sees it is another's.
func TestTheInstallMarkIsCheckedAgain(t *testing.T) {
	for name, c := range map[string]struct {
		markedBy byte
		want     string
	}{"unmarked": {0, markerOK}, "marked by another": {'b', markerOther}} {
		dir, up := t.TempDir(), false
		bk, _ := objectstore.NewLocal(dir)
		_, srv := driveOnBucket(t, dir, 'a')
		if c.markedBy != 0 {
			_, other := driveOnBucket(t, dir, c.markedBy)
			if err := other.putInstallMarker(context.Background(), bk, false); err != nil {
				t.Fatal(err)
			}
		}
		srv.Backend = silentBucket{bk, &up}
		srv.leaveInstallMarker(context.Background(), srv.Backend)
		if got := srv.installMarkerState(); got != markerNotChecked {
			t.Fatalf("%s, silent: %s", name, got)
		}
		srv.recheckInstallMarker(context.Background())
		if got := srv.installMarkerState(); got != markerNotChecked {
			t.Fatalf("%s, still silent: %s", name, got)
		}
		up = true
		srv.recheckInstallMarker(context.Background())
		if got := srv.installMarkerState(); got != c.want {
			t.Fatalf("%s, back: %s, want %s", name, got, c.want)
		}
	}
}

// The operator's totals: counts and bytes, no ids.
func TestOperatorCounts(t *testing.T) {
	ts, srv := newTestServer(t)
	owner := "user-7"
	tenantID, _, content := ownerTenantWithFile(t, ts.URL, owner)
	fake := newPerHandleMEKs()
	srv.MEKs = fake
	raw := doOperatorGet(t, ts, "/v1/admin/counts")
	var all map[string]any
	if err := json.Unmarshal([]byte(raw), &all); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	if all["install_marker"] != markerNoBucket {
		t.Fatalf("install_marker in %s", raw)
	}
	c := map[string]int64{}
	for k, v := range all {
		if n, ok := v.(float64); ok {
			c[k] = int64(n)
		}
	}
	if c["tenants"] != 1 || c["tenants_with_vault_key"] != 0 || c["tenants_with_files"] != 1 || c["files"] != 1 ||
		c["bytes"] != int64(len(content)) || c["files_under_instance_key"] != 1 {
		t.Fatalf("counts = %s", raw)
	}
	if strings.Contains(raw, tenantID) || strings.Contains(raw, owner) {
		t.Fatalf("an id in the totals: %s", raw)
	}
}
