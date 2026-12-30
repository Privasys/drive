package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"strings"
	"time"

	"github.com/Privasys/drive/service/internal/config"
	"github.com/Privasys/drive/service/internal/objectstore"
)

// The install marker. Everything Drive needs to open what is in its bucket
// (the index, the wrapped file keys, the instance key) is on its sealed
// volume. A Drive that started with an empty volume would, once configured,
// serve an empty instance beside a full bucket, and people would start again
// in it. So Drive leaves a mark in the bucket: a keyed digest of the instance
// key, under the app's own id. Configuring that bucket on a Drive that holds
// another instance key is refused.
//
// A first install finds no mark and is never held up. A bucket that cannot be
// asked holds nothing up either: the operator is told the check was not made
// (the configure answer and /v1/admin/counts), and the hourly sweep makes it
// again until it has been.

// Where the mark stands, as the operator sees it.
const (
	markerNoBucket   = "no_bucket"     // files are on the Drive's own disk
	markerOK         = "ok"            // the bucket carries this install's mark
	markerNone       = "none"          // no mark yet; it is about to be left
	markerNotChecked = "not_checked"   // the bucket did not answer
	markerOther      = "other_install" // the bucket carries another install's mark
)

func (s *Server) setMarkerState(state string) {
	s.markerMu.Lock()
	s.markerState = state
	s.markerMu.Unlock()
}

func (s *Server) installMarkerState() string {
	s.markerMu.Lock()
	defer s.markerMu.Unlock()
	if s.markerState == "" {
		return markerNoBucket
	}
	return s.markerState
}

// recheckInstallMarker makes a check that could not be made before.
func (s *Server) recheckInstallMarker(ctx context.Context) {
	switch s.installMarkerState() {
	case markerNone, markerNotChecked:
		s.leaveInstallMarker(ctx, s.instanceBackend())
	}
}

// openInstanceBackend builds a configured bucket's store. Swappable in tests.
var openInstanceBackend = buildBYOBackend

const installMarkerTimeout = 20 * time.Second

var errOtherInstallsBucket = errors.New("other_install: this bucket already belongs to this app with another instance key, so the data that opens it is not on this disk. Nothing was changed. Put the right disk back, or send new_install true to give up what the bucket holds")

func (s *Server) installMarkerKey() string {
	app := s.Platform.AppIDHex()
	if app == "" {
		return ""
	}
	return "instance/" + app + "/install-marker"
}

func (s *Server) installMarker() string {
	mac := hmac.New(sha256.New, s.MEK)
	mac.Write([]byte("privasys-drive install marker v1\n" + s.Platform.AppIDHex()))
	return hex.EncodeToString(mac.Sum(nil))
}

// readInstallMarker returns the mark in bk, or "" when there is none.
func (s *Server) readInstallMarker(ctx context.Context, bk objectstore.Backend) (string, error) {
	rc, err := bk.GetChunk(ctx, s.installMarkerKey())
	if errors.Is(err, objectstore.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, 256))
	return strings.TrimSpace(string(b)), err
}

// checkInstallMarker refuses a configuration that points this Drive at the
// bucket of another install of the same app. newInstall gives that up. It
// reports where the mark stands, for the operator.
func (s *Server) checkInstallMarker(ctx context.Context, c *config.Config, newInstall bool) (string, error) {
	ct, remote := objectContentType(c.ObjectBackend)
	if !remote || s.installMarkerKey() == "" {
		return markerNoBucket, nil
	}
	if cur := s.CurrentConfig(); cur != nil && cur.ObjectBackend == c.ObjectBackend &&
		cur.ObjectBucket == c.ObjectBucket && cur.ObjectCredential == c.ObjectCredential {
		return s.installMarkerState(), nil // the bucket this Drive already runs on
	}
	ctx, cancel := context.WithTimeout(ctx, installMarkerTimeout)
	defer cancel()
	bk, err := openInstanceBackend(ctx, ct, c.ObjectBucket, []byte(c.ObjectCredential))
	if err != nil {
		log.Printf("install marker: not checked, the bucket could not be opened: %v", err)
		return markerNotChecked, nil
	}
	if closer, ok := bk.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	mark, err := s.readInstallMarker(ctx, bk)
	if err != nil {
		log.Printf("install marker: not checked, the bucket did not answer: %v", err)
		return markerNotChecked, nil
	}
	if mark == "" {
		return markerNone, nil
	}
	if hmac.Equal([]byte(mark), []byte(s.installMarker())) {
		return markerOK, nil
	}
	if !newInstall {
		return markerOther, errOtherInstallsBucket
	}
	log.Printf("install marker: the operator gave up what another install left in the bucket")
	if err := s.putInstallMarker(ctx, bk, true); err != nil {
		return markerOther, err
	}
	return markerOK, nil
}

func (s *Server) putInstallMarker(ctx context.Context, bk objectstore.Backend, replace bool) error {
	key, mark := s.installMarkerKey(), []byte(s.installMarker())
	if replace {
		if err := bk.Delete(ctx, key); err != nil {
			return fmt.Errorf("install marker: %w", err)
		}
	}
	return bk.PutChunk(ctx, key, bytes.NewReader(mark), int64(len(mark)))
}

// leaveInstallMarker leaves this install's mark in the bucket it runs on, if
// none is there. Another install's mark is never overwritten here.
func (s *Server) leaveInstallMarker(ctx context.Context, bk objectstore.Backend) {
	if s.installMarkerKey() == "" {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, installMarkerTimeout)
	defer cancel()
	mark, err := s.readInstallMarker(ctx, bk)
	switch {
	case err != nil:
		s.setMarkerState(markerNotChecked)
		log.Printf("install marker: %v", err)
	case mark == "":
		if err := s.putInstallMarker(ctx, bk, false); err != nil {
			s.setMarkerState(markerNone)
			log.Printf("install marker: %v", err)
			return
		}
		s.setMarkerState(markerOK)
	case hmac.Equal([]byte(mark), []byte(s.installMarker())):
		s.setMarkerState(markerOK)
	default:
		s.setMarkerState(markerOther)
		log.Printf("install marker: WARNING, the bucket belongs to an install with another instance key")
	}
}
