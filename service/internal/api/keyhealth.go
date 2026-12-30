package api

import (
	"context"
	"errors"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/Privasys/drive/service/internal/config"
	"github.com/Privasys/drive/service/internal/store"
	"github.com/Privasys/drive/service/internal/vaultmek"
)

// keyAttentionBefore is how long before a key's end the alarm starts. A key
// is due for renewal 30 days after it was made, so by then its owner has not
// signed in for a month, or their renewals fail.
const keyAttentionBefore = 30 * 24 * time.Hour

// keyFailingAfter is the age from which a failed renewal starts the alarm at
// once: ten days after the key was due, so that one bad day does not.
const keyFailingAfter = mekRotateAfter + 10*24*time.Hour

// keyHealthEvery is how long an answer is kept: the route takes no
// credential, so it must not be a way to load the database.
const keyHealthEvery = 5 * time.Minute

// keyHealth is the last answer.
type keyHealth struct {
	mu   sync.Mutex
	at   time.Time
	code int
	word string
}

// handleKeyHealth is what a monitor reads to page someone before a key ends:
// "ok" or "attention", and nothing about why, how many or whose. The operator
// finds which key on GET /v1/admin/tenant-keys/records. When the records
// cannot be read it is 503, never "ok".
func (s *Server) handleKeyHealth(w http.ResponseWriter, r *http.Request) {
	h := &s.keyHealth
	h.mu.Lock()
	if h.at.IsZero() || time.Since(h.at) >= keyHealthEvery {
		// The answer is kept, so a caller who hangs up must not decide it.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
		attention, err := s.keysNeedAttention(ctx)
		cancel()
		switch {
		case err != nil:
			log.Printf("key health: %v", err)
			h.code, h.word = http.StatusServiceUnavailable, "unknown"
		case attention:
			h.code, h.word = http.StatusOK, "attention"
		default:
			h.code, h.word = http.StatusOK, "ok"
		}
		h.at = time.Now()
	}
	code, word := h.code, h.word
	h.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, code, map[string]string{"keys": word})
}

// keysNeedAttention reports whether a key has fewer than keyAttentionBefore
// left, is of unknown age, or is well past due and its last renewal failed.
func (s *Server) keysNeedAttention(ctx context.Context) (bool, error) {
	cfg := s.CurrentConfig()
	if s.Store == nil || cfg == nil {
		return false, errors.New("not configured")
	}
	holders, err := s.Store.ListTenantMekRefs(ctx)
	if err != nil {
		return false, err
	}
	if cfg.Mode == config.ModeEscrowed && cfg.OrgMEKRef != "" {
		holders = append(holders, store.TenantMekRefRow{MekRef: cfg.OrgMEKRef})
	}
	failed := s.rotationFailures()
	attention := false
	for _, h := range holders {
		ref, err := vaultmek.ParseRef(h.MekRef)
		if err != nil {
			return false, errors.New("a key record cannot be read")
		}
		if _, fails := failed[short(h.TenantID)]; fails && h.TenantID != "" && olderThan(ref, keyFailingAfter) {
			attention = true
		}
		if ref.RotatedAt == 0 || time.Until(time.Unix(ref.RotatedAt, 0).Add(mekLifetime)) < keyAttentionBefore {
			attention = true
		}
	}
	return attention, nil
}
