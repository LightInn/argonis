package store

import (
	"context"
	"fmt"
	"time"
)

// ResetDerivedCache vide le cache du classement des textes : un processus qui démarre.
func ResetDerivedCache() { derived = derivedCache{} }

// DerivedComputed : le nombre de passages des règles de texte depuis ResetDerivedCache.
func DerivedComputed() int64 { return derived.computed.Load() }

// AgeRedeploys recule de d l'heure des demandes de redéploiement (expiration).
func (s *Store) AgeRedeploys(ctx context.Context, d time.Duration) error {
	_, err := s.db.ExecContext(ctx, `UPDATE redeploys SET at = strftime('%Y-%m-%dT%H:%M:%SZ', at, ?)`, fmt.Sprintf("-%d seconds", int(d.Seconds())))
	return err
}
