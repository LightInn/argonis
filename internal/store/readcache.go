package store

import (
	"context"
	"errors"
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
//   - après une écriture d'un autre processus (le collecteur), la lecture suivante attend
//     aussi le nouveau calcul, dans sa borne, si le précédent date de plus d'un intervalle
//     (minRebuildGap) : la première page qui suit une analyse la montre. Pendant l'analyse, le
//     collecteur écrit en continu : un recalcul vient d'avoir lieu, l'instantané précédent est
//     servi sans attendre et le suivant se calcule en arrière-plan, à son heure.
// Une page lit data_gen une fois, à sa première lecture, puis garde le même instantané pour
// toutes les autres (WithSnapshotWait) : ses parties disent la même chose.
// Un instantané plus vieux que maxAge est recalculé en arrière-plan (pertinence et
// reports dépendent de la date).

type readCache struct {
	maxAge time.Duration

	cur      atomic.Pointer[snapshot]
	dirty    atomic.Bool // écriture locale : le prochain calcul doit être attendu
	building sync.Mutex  // un seul calcul à la fois
	bgActive atomic.Bool

	lastBuild atomic.Int64 // fin du dernier calcul (UnixNano)
	lastDur   atomic.Int64 // durée du dernier calcul
	deferred  atomic.Bool  // un recalcul différé est déjà programmé

	genMu    sync.Mutex
	genAt    time.Time
	genValue int64

	release   func()      // rend la mémoire libre au système (ReleaseAfterBuild)
	releasing atomic.Bool // un rendu est déjà programmé
}

// releaseDelay : un recalcul est suivi des vues qu'il sert (vue d'ensemble, plan d'action,
// pages) ; la mémoire est rendue une fois ces déchets-là produits aussi.
const releaseDelay = 3 * time.Second

// ReleaseAfterBuild fait appeler release (en général debug.FreeOSMemory) peu après chaque
// recalcul de l'instantané. Un recalcul jette plusieurs dizaines de Mo que le runtime garde
// sinon tant que sa limite est loin : rares (quelques fois par heure), les rendre coûte un
// ramasse-miettes de quelques millisecondes et garde le dashboard au plus près de ses données.
func (s *Store) ReleaseAfterBuild(release func()) {
	if s.cache != nil {
		s.cache.release = release
	}
}

// releaseSoon programme un rendu de mémoire, un seul à la fois.
func (c *readCache) releaseSoon() {
	if c.release == nil || !c.releasing.CompareAndSwap(false, true) {
		return
	}
	time.AfterFunc(releaseDelay, func() {
		c.releasing.Store(false)
		c.release()
	})
}

// minRebuildGap est le délai minimal entre deux recalculs en arrière-plan : pendant une analyse,
// le collecteur écrit en continu, et chaque recalcul coûte plusieurs dixièmes de seconde de CPU
// (voir BenchmarkSnapshot). Un recalcul dure en plus au moins 8 fois sa durée : il ne prend jamais
// plus d'environ un neuvième d'un cœur. Une écriture se voit au plus de cet ordre plus tard.
var minRebuildGap = time.Second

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
	if _, err := s.snap(ctx); err != nil {
		return err
	}
	s.warmViews(ctx)
	return nil
}

// warmViews calcule d'avance ce que la vue d'ensemble demande à chaque nouvel instantané
// (synthèse, plan d'action, risques) : gardé avec l'instantané, le premier visiteur ne
// l'attend plus. Une erreur ici se retrouvera à la lecture : elle n'est pas remontée.
func (s *Store) warmViews(ctx context.Context) {
	_, _ = s.Overview(ctx)
	_, _ = s.Actions(ctx, "", "")
	_, _ = s.Risks(ctx)
}

// generation lit data_gen, au plus une fois par genCheckEvery ; fresh : tout de suite (la
// première lecture d'une page, qui doit voir une écriture même toute récente).
func (c *readCache) generation(ctx context.Context, s *Store, fresh bool) (int64, error) {
	c.genMu.Lock()
	defer c.genMu.Unlock()
	if !fresh && time.Since(c.genAt) < genCheckEvery {
		return c.genValue, nil
	}
	g, err := s.DataGeneration(ctx)
	if err != nil {
		return 0, err
	}
	c.genValue, c.genAt = g, time.Now()
	return g, nil
}

// pinnedKey porte dans un contexte un instantané partagé (PinSnapshot).
type pinnedKey struct{}

type pinned struct {
	mu sync.Mutex
	sn *snapshot
}

// PinSnapshot renvoie un contexte dont les lectures partagent un même instantané tant que les
// données ne changent pas (data_gen). Pour le collecteur, sans cache, qui enchaîne après une
// analyse des lecteurs de tous les constats (alertes, correctifs, historique) : chacun
// recalculait l'instantané complet (100 ms et 140 Mo sur 30 000 constats).
func (*Store) PinSnapshot(ctx context.Context) context.Context {
	return context.WithValue(ctx, pinnedKey{}, &pinned{})
}

// SnapshotBuilds donne le nombre d'instantanés calculés par ce processus.
func (s *Store) SnapshotBuilds() int64 { return s.builds.Load() }

// snapAll renvoie l'instantané complet à utiliser pour une lecture (voir snap pour le filtre de dossier).
func (s *Store) snapAll(ctx context.Context) (*snapshot, error) {
	c := s.cache
	if c == nil {
		if p, ok := ctx.Value(pinnedKey{}).(*pinned); ok {
			return s.pinnedSnapshot(ctx, p)
		}
		return s.buildSnapshot(ctx)
	}
	ctx = context.WithoutCancel(ctx) // un calcul partagé ne s'arrête pas si un visiteur part
	b, _ := ctx.Value(waitKey{}).(*waitBound)
	if b != nil && !c.dirty.Load() {
		if sn := b.sn.Load(); sn != nil {
			return sn, nil // l'instantané de cette page
		}
	}
	gen, err := c.generation(ctx, s, b != nil)
	if err != nil {
		// Base pas encore migrée par le collecteur (lecture seule) : pas de compteur, pas de cache.
		return s.buildSnapshot(ctx)
	}
	sn, err := s.cachedSnapshot(ctx, gen, b)
	if err == nil && b != nil {
		b.sn.Store(sn)
	}
	return sn, err
}

// ForeignWriteWait : sans borne de page (API, MCP), l'attente la plus longue du calcul qui
// montre une écriture du collecteur ; au-delà, l'instantané précédent.
var ForeignWriteWait = 2 * time.Second

// cachedSnapshot : l'instantané de la génération gen, gardé ou calculé (b : la borne d'une page).
func (s *Store) cachedSnapshot(ctx context.Context, gen int64, b *waitBound) (*snapshot, error) {
	c := s.cache
	cur := c.cur.Load()
	if cur != nil && cur.gen == gen {
		if time.Since(cur.builtAt) >= c.maxAge {
			s.rebuildInBackground(ctx)
		}
		return cur, nil
	}
	if cur != nil && !c.dirty.Load() {
		return s.awaitForeignWrite(ctx, gen, cur, b)
	}
	if b != nil {
		by := b.start.Add(b.d)
		if cur != nil { // écriture locale : elle doit se voir, l'attente est plus longue
			by = b.start.Add(max(b.d, LocalWriteWait))
		}
		sn, err := s.rebuildBy(ctx, gen, cur, by)
		if err == nil && sn == cur {
			b.stale.Store(true)
		}
		return sn, err
	}
	return s.rebuild(ctx, gen)
}

// awaitForeignWrite : après une écriture d'un autre processus, le calcul qui la montre est
// attendu jusqu'à la borne de la lecture, s'il peut partir tout de suite. Moins d'un
// intervalle après le précédent (minRebuildGap), le collecteur écrit en continu (une
// analyse) : l'instantané précédent est servi sans attendre, le calcul suit à son heure.
func (s *Store) awaitForeignWrite(ctx context.Context, gen int64, cur *snapshot, b *waitBound) (*snapshot, error) {
	c := s.cache
	if time.Since(time.Unix(0, c.lastBuild.Load())) < c.gap() {
		s.rebuildInBackground(ctx)
		return cur, nil
	}
	by := time.Now().Add(ForeignWriteWait)
	if b != nil {
		by = b.start.Add(b.d)
	}
	return s.rebuildBy(ctx, gen, cur, by)
}

// ErrSnapshotPending : le premier instantané n'est pas encore calculé et la lecture ne
// pouvait pas l'attendre plus longtemps (WithSnapshotWait). Le calcul continue.
var ErrSnapshotPending = errors.New("calcul des constats en cours")

type waitKey struct{}

// waitBound : la borne d'attente d'une requête (WithSnapshotWait), et son instantané.
type waitBound struct {
	start time.Time
	d     time.Duration
	stale atomic.Bool // l'instantané servi ne montre pas une écriture locale (SnapshotStale)
	// sn : l'instantané de la requête, gardé pour toutes ses lectures (une écriture du
	// collecteur pendant le rendu n'en change que la suite) ; repris après une écriture locale.
	sn atomic.Pointer[snapshot]
}

// LocalWriteWait : l'attente bornée d'un instantané qui doit montrer une écriture de ce
// processus (suivi, criticité…). Le propriétaire vient d'agir : il doit voir sa décision,
// quitte à attendre le calcul ; au-delà, SnapshotStale le dit.
var LocalWriteWait = 15 * time.Second

// WithSnapshotWait borne l'attente d'un instantané à calculer pour toutes les lectures de ctx
// (une page en fait plusieurs : la borne vaut pour l'ensemble), qui partagent le même
// instantané. Passé ce délai, une lecture
// sert l'instantané précédent ; sans instantané (premier calcul après le démarrage), elle
// échoue avec ErrSnapshotPending. Après une écriture locale, la borne passe à LocalWriteWait.
// Sans cette borne (API, MCP), la lecture attend le calcul.
func WithSnapshotWait(ctx context.Context, d time.Duration) context.Context {
	return context.WithValue(ctx, waitKey{}, &waitBound{start: time.Now(), d: d})
}

// SnapshotStale dit si une lecture de ctx (WithSnapshotWait) a servi l'instantané d'avant une
// écriture locale, faute d'avoir pu attendre son calcul : la page doit le dire ou se recharger.
func SnapshotStale(ctx context.Context) bool {
	b, ok := ctx.Value(waitKey{}).(*waitBound)
	return ok && b.stale.Load()
}

// rebuildBy lance le calcul et l'attend jusqu'à by au plus ; il se poursuit ensuite seul.
func (s *Store) rebuildBy(ctx context.Context, gen int64, cur *snapshot, by time.Time) (*snapshot, error) {
	type built struct {
		sn  *snapshot
		err error
	}
	done := make(chan built, 1)
	go func() {
		sn, err := s.rebuild(ctx, gen)
		done <- built{sn, err}
	}()
	t := time.NewTimer(time.Until(by))
	defer t.Stop()
	select {
	case b := <-done:
		return b.sn, b.err
	case <-t.C:
		if cur != nil { // écriture locale pas encore prise en compte : l'instantané précédent
			return cur, nil
		}
		return nil, ErrSnapshotPending
	}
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
	t0 := time.Now()
	sn, err := s.buildSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	c.cur.Store(sn)
	c.lastDur.Store(int64(time.Since(t0)))
	c.lastBuild.Store(time.Now().UnixNano())
	c.releaseSoon()
	return sn, nil
}

// rebuildInBackground recalcule l'instantané sans faire attendre personne, au plus tôt un
// intervalle après le précédent : trop tôt, le recalcul est différé (un seul à la fois) plutôt
// que perdu, pour qu'une écriture finisse toujours par se voir sans nouvelle visite.
// rebuildInBackground : ctx est déjà détaché de la requête (WithoutCancel).
func (s *Store) rebuildInBackground(ctx context.Context) {
	c := s.cache
	gap := c.gap()
	if since := time.Since(time.Unix(0, c.lastBuild.Load())); since < gap {
		if c.deferred.CompareAndSwap(false, true) {
			time.AfterFunc(gap-since, func() {
				c.deferred.Store(false)
				s.rebuildNow(ctx)
			})
		}
		return
	}
	s.rebuildNow(ctx)
}

// gap : l'intervalle minimal entre deux recalculs (voir minRebuildGap).
func (c *readCache) gap() time.Duration {
	return max(minRebuildGap, 8*time.Duration(c.lastDur.Load()))
}

func (s *Store) rebuildNow(ctx context.Context) {
	c := s.cache
	if !c.bgActive.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer c.bgActive.Store(false)
		g, err := s.DataGeneration(ctx)
		if err == nil {
			if _, err = s.rebuild(ctx, g); err == nil {
				s.warmViews(ctx)
			}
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

// SnapshotBuiltAt : la fin du calcul de l'instantané gardé, sans lire la base (zéro : aucun).
func (s *Store) SnapshotBuiltAt() time.Time {
	if s.cache == nil {
		return time.Time{}
	}
	if sn := s.cache.cur.Load(); sn != nil {
		return sn.builtAt
	}
	return time.Time{}
}

// SnapshotCovers dit si l'instantané gardé contient les écritures faites jusqu'à t : calculé à
// la génération courante, ou commencé après t. Sans cache, chaque lecture recalcule : vrai.
// Après une écriture d'un autre processus, l'ancien instantané est servi le temps du nouveau
// calcul : une vue qui compare avant et après (revérification d'un geste) attend celui-ci.
func (s *Store) SnapshotCovers(ctx context.Context, t time.Time) bool {
	c := s.cache
	if c == nil {
		return true
	}
	sn := c.cur.Load()
	if sn == nil || sn.startedAt.After(t) {
		return true // aucun gardé : la prochaine lecture calcule
	}
	gen, err := s.DataGeneration(ctx) // pas la valeur gardée 250 ms : l'écriture peut dater de moins
	return err == nil && sn.gen == gen
}

// Cached indique si l'instantané est gardé entre deux lectures (EnableReadCache).
func (s *Store) Cached() bool { return s.cache != nil }

func (s *Store) pinnedSnapshot(ctx context.Context, p *pinned) (*snapshot, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	gen, err := s.DataGeneration(ctx)
	if err == nil && p.sn != nil && p.sn.gen == gen && time.Since(p.sn.builtAt) < 10*time.Minute {
		return p.sn, nil
	}
	sn, err := s.buildSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	p.sn = sn
	return sn, nil
}
