package store

import (
	"slices"
	"sync"
	"time"
)

// Cache de lecture, réservé au dashboard. Les constats se recalculent à chaque page
// (jointures, pertinence) alors que la base ne change qu'à chaque analyse : on garde le
// résultat quelques secondes, et une seule requête à la fois calcule la même valeur.
// Le collecteur ne l'active pas : ses alertes doivent voir les données du moment.

type readCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	entries map[string]*cacheEntry
}

type cacheEntry struct {
	once    sync.Once
	at      time.Time
	value   any
	err     error
	waiting sync.WaitGroup
}

// EnableReadCache garde les résultats de Findings et Overview pendant ttl, et autorise
// plusieurs lectures en parallèle (le mode WAL le permet : une page lente ne bloque plus
// les autres). À appeler une fois, au démarrage du dashboard.
func (s *Store) EnableReadCache(ttl time.Duration, readers int) {
	s.cache = &readCache{ttl: ttl, entries: map[string]*cacheEntry{}}
	s.db.SetMaxOpenConns(max(readers, 1))
}

// InvalidateReadCache oublie les résultats gardés : à appeler après une écriture du dashboard.
func (s *Store) InvalidateReadCache() {
	if s.cache == nil {
		return
	}
	s.cache.mu.Lock()
	clear(s.cache.entries)
	s.cache.mu.Unlock()
}

// cached renvoie la valeur de la clé, calculée par fn au plus une fois par ttl. Sans cache
// activé, fn est appelée directement.
func cached[T any](s *Store, key string, fn func() (T, error)) (T, error) {
	c := s.cache
	if c == nil {
		return fn()
	}
	c.mu.Lock()
	e := c.entries[key]
	if e == nil || time.Since(e.at) > c.ttl {
		if len(c.entries) >= 32 {
			clear(c.entries)
		}
		e = &cacheEntry{at: time.Now()}
		c.entries[key] = e
	}
	c.mu.Unlock()
	e.once.Do(func() { e.value, e.err = fn() })
	if e.err != nil {
		c.mu.Lock()
		if c.entries[key] == e {
			delete(c.entries, key) // une erreur n'est pas gardée
		}
		c.mu.Unlock()
		var zero T
		return zero, e.err
	}
	return e.value.(T), nil
}

func cloneSlice[T any](s []T) []T { return slices.Clone(s) }
