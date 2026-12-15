package store

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// Cache de l'instantané des constats (voir snapshot.go).
//
// Sans cache (collecteur, tests), chaque lecture recalcule l'instantané : les alertes
// voient les données du moment. Avec le cache (dashboard, API, MCP), l'instantané est
// gardé tant que data_gen ne bouge pas. Quand il bouge :
//   - après une écriture de ce processus (suivi, criticité…), la lecture suivante attend
//     le nouveau calcul : l'utilisateur voit tout de suite ce qu'il vient de changer ;
//   - après une écriture d'un autre processus (le collecteur), l'ancien instantané est
//     servi pendant que le nouveau se calcule en arrière-plan : aucune page n'attend une analyse.
// Un instantané plus vieux que maxAge est aussi recalculé en arrière-plan (pertinence et
// reports dépendent de la date).

type readCache struct {
	maxAge time.Duration

	cur      atomic.Pointer[snapshot]
	dirty    atomic.Bool // écriture locale : le prochain calcul doit être attendu
	building sync.Mutex  // un seul calcul à la fois
	bgActive atomic.Bool

	genMu    sync.Mutex
	genAt    time.Time
	genValue int64
}

// genCheckEvery limite la lecture de data_gen : une page en déclenche souvent plusieurs.
const genCheckEvery = 250 * time.Millisecond

// EnableReadCache garde l'instantané des constats (recalculé en arrière-plan au plus tard
// après maxAge) et autorise readers lectures en parallèle (le mode WAL le permet).
// À appeler une fois, au démarrage d'un processus qui ne fait presque que lire.
func (s *Store) EnableReadCache(maxAge time.Duration, readers int) {
	s.cache = &readCache{maxAge: maxAge}
	s.db.SetMaxOpenConns(max(readers, 1))
}

// InvalidateReadCache signale une écriture de ce processus : la prochaine lecture attend
// l'instantané à jour.
func (s *Store) InvalidateReadCache() {
	if s.cache == nil {
		return
	}
	s.cache.dirty.Store(true)
	s.cache.genMu.Lock()
	s.cache.genAt = time.Time{}
	s.cache.genMu.Unlock()
}

// Warm calcule l'instantané tout de suite (au démarrage), pour que la première page n'attende pas.
func (s *Store) Warm(ctx context.Context) error {
	_, err := s.snap(ctx)
	return err
}

func (c *readCache) generation(ctx context.Context, s *Store) (int64, error) {
	c.genMu.Lock()
	defer c.genMu.Unlock()
	if time.Since(c.genAt) < genCheckEvery {
		return c.genValue, nil
	}
	g, err := s.DataGeneration(ctx)
	if err != nil {
		return 0, err
	}
	c.genValue, c.genAt = g, time.Now()
	return g, nil
}

// snap renvoie l'instantané à utiliser pour une lecture.
func (s *Store) snap(ctx context.Context) (*snapshot, error) {
	c := s.cache
	if c == nil {
		return s.buildSnapshot(ctx)
	}
	ctx = context.WithoutCancel(ctx) // un calcul partagé ne s'arrête pas si un visiteur part
	gen, err := c.generation(ctx, s)
	if err != nil {
		// Base pas encore migrée par le collecteur (lecture seule) : pas de compteur, pas de cache.
		return s.buildSnapshot(ctx)
	}
	cur := c.cur.Load()
	if cur != nil && cur.gen == gen && time.Since(cur.builtAt) < c.maxAge {
		return cur, nil
	}
	if cur != nil && !c.dirty.Load() {
		s.rebuildInBackground()
		return cur, nil
	}
	return s.rebuild(ctx, gen)
}

// rebuild calcule un nouvel instantané si personne ne l'a fait entre-temps.
func (s *Store) rebuild(ctx context.Context, gen int64) (*snapshot, error) {
	c := s.cache
	c.building.Lock()
	defer c.building.Unlock()
	if cur := c.cur.Load(); cur != nil && cur.gen >= gen && time.Since(cur.builtAt) < c.maxAge && !c.dirty.Load() {
		return cur, nil
	}
	c.dirty.Store(false)
	sn, err := s.buildSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	c.cur.Store(sn)
	return sn, nil
}

func (s *Store) rebuildInBackground() {
	c := s.cache
	if !c.bgActive.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer c.bgActive.Store(false)
		ctx := context.Background()
		g, err := s.DataGeneration(ctx)
		if err == nil {
			_, _ = s.rebuild(ctx, g)
		}
	}()
}

// SnapshotVersion identifie l'instantané servi en ce moment : deux lectures de même
// version voient exactement les mêmes constats. Sert de clé au cache des pages rendues.
func (s *Store) SnapshotVersion(ctx context.Context) (string, error) {
	sn, err := s.snap(ctx)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d.%d", sn.gen, sn.builtAt.UnixNano()), nil
}

// Cached indique si l'instantané est gardé entre deux lectures (EnableReadCache).
func (s *Store) Cached() bool { return s.cache != nil }
