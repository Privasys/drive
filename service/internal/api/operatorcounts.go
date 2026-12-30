package api

import (
	"net/http"
	"time"

	"github.com/Privasys/drive/service/internal/store"
	"github.com/Privasys/drive/service/internal/vaultmek"
)

// handleOperatorCounts tells the instance operator how much this Drive holds,
// as totals only: no ids, names or per-tenant figures. It is what a decision
// about the instance's disk or keys has to weigh.
func (s *Server) handleOperatorCounts(w http.ResponseWriter, r *http.Request, p *Principal) {
	if err := s.operatorAllowed(p); err != nil {
		httpError(w, http.StatusForbidden, err)
		return
	}
	c, err := s.Store.InstanceCounts(r.Context())
	if err != nil {
		httpError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		store.InstanceCounts
		InstallMarker string `json:"install_marker"`
	}{c, s.installMarkerState()})
}

// rotationFailure is a tenant key rotation that did not happen.
type rotationFailure struct {
	Count int       `json:"count"`
	Last  time.Time `json:"last"`
	Error string    `json:"error"`
}

func (s *Server) noteRotation(tenantID string, err error) {
	s.rotationMu.Lock()
	defer s.rotationMu.Unlock()
	if err == nil {
		delete(s.rotationFails, tenantID)
		return
	}
	if s.rotationFails == nil {
		s.rotationFails = map[string]rotationFailure{}
	}
	f := s.rotationFails[tenantID]
	msg := err.Error()
	if len(msg) > 300 {
		msg = msg[:300]
	}
	s.rotationFails[tenantID] = rotationFailure{Count: f.Count + 1, Last: time.Now().UTC(), Error: msg}
}

func (s *Server) rotationFailures() map[string]rotationFailure {
	s.rotationMu.Lock()
	defer s.rotationMu.Unlock()
	out := make(map[string]rotationFailure, len(s.rotationFails))
	for id, f := range s.rotationFails {
		out[short(id)] = f
	}
	return out
}

// rotationDue reports whether a key generation is old enough to be renewed.
func rotationDue(ref vaultmek.Ref) bool {
	return ref.RotatedAt == 0 || time.Since(time.Unix(ref.RotatedAt, 0)) > mekRotateAfter
}
