package api

import (
	"errors"
	"net/http"

	"github.com/Privasys/drive/service/internal/store"
)

// maxPathDepth bounds the walk to the root, as the store's own walks are.
const maxPathDepth = 4096

// handleNodePath answers where a node is: the node and the folders above it,
// outermost first, so an address that names only a node can show its trail.
// The walk stops at the first folder the caller may not read: someone a
// folder was shared with sees the trail from that folder down, and learns
// neither the names nor the number of the folders above it.
func (s *Server) handleNodePath(w http.ResponseWriter, r *http.Request, p *Principal) {
	tenantID := r.PathValue("tenantID")
	nodeID := r.PathValue("nodeID")
	if !s.allowNodeRead(r.Context(), p, tenantID, nodeID) {
		httpError(w, http.StatusForbidden, errors.New("forbidden"))
		return
	}
	var trail []*store.Node
	for id := nodeID; id != "" && len(trail) < maxPathDepth; {
		if id != nodeID && !s.allowNodeRead(r.Context(), p, tenantID, id) {
			break
		}
		n, err := s.Store.GetNode(r.Context(), tenantID, id)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		trail = append([]*store.Node{n}, trail...)
		id = n.ParentID.String
	}
	writeJSON(w, http.StatusOK, s.mapNodesWithIndex(r.Context(), tenantID, trail))
}
