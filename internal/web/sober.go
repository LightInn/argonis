package web

import (
	"context"
	"sync"
	"time"

	"github.com/LightInn/argonis/internal/settings"
)

// soberCache garde quelques secondes le réglage « mode sobre » (display.sober), lu à
// chaque page : il change rarement et ne justifie pas une lecture de la base par rendu.
type soberCache struct {
	mu  sync.Mutex
	at  time.Time
	val bool
}

// sober dit si le mode sobre est imposé à tous : réglage enregistré, sinon ce que le
// collecteur a publié, sinon ARGONIS_SOBER lu par le dashboard lui-même.
func (s *Server) sober() bool {
	s.soberC.mu.Lock()
	defer s.soberC.mu.Unlock()
	if time.Since(s.soberC.at) < 5*time.Second {
		return s.soberC.val
	}
	v := s.Fallback.Sober
	if s.Store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if cur, _, err := settings.Snapshot(ctx, s.Store, s.Fallback); err == nil {
			for _, f := range cur {
				if f.Key == "display.sober" {
					v = f.Value == "true"
				}
			}
		}
	}
	s.soberC.at, s.soberC.val = time.Now(), v
	return v
}

// forgetSober oublie la valeur gardée, après un enregistrement des réglages.
func (s *Server) forgetSober() {
	s.soberC.mu.Lock()
	s.soberC.at = time.Time{}
	s.soberC.mu.Unlock()
}
