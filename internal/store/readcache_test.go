package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func cacheFixture(t *testing.T) (web, collector *Store) {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.db")
	var err error
	web, err = Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = web.Close() })
	collector, err = Open(context.Background(), path) // l'autre processus
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = collector.Close() })
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(collector.ReplacePackages(ctx, "img", []Pkg{{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"}}, ""))
	must(collector.SyncTargets(ctx, "n", []Target{{ID: "n/app", Kind: "container", Name: "app", Source: "img", CoolifyGit: "me/app"}}, ""))
	must(collector.UpsertVuln(ctx, Vuln{ID: "GHSA-1", Summary: "x", Severity: "HIGH", Score: 7.5}))
	must(collector.SetPackageVulns(ctx, PkgKey{"npm", "lodash", "4.17.15"}, []PkgVuln{{VulnID: "GHSA-1"}}))
	web.EnableReadCache(time.Hour, 4)
	return web, collector
}

func TestSnapshotCache(t *testing.T) {
	ctx := context.Background()
	web, collector := cacheFixture(t)
	fs, err := web.Findings(ctx, FindingFilter{})
	if err != nil || len(fs) != 1 {
		t.Fatalf("%v %v", fs, err)
	}
	first := web.cache.cur.Load()
	if fs, _ := web.Findings(ctx, FindingFilter{}); len(fs) != 1 || web.cache.cur.Load() != first {
		t.Fatal("la deuxième lecture doit réutiliser l'instantané")
	}

	// Écriture du dashboard : vue tout de suite.
	if err := web.SetTriage(ctx, "n/app", "GHSA-1", StatusFalsePositive, "pas utilisé", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if fs, _ := web.Findings(ctx, FindingFilter{}); len(fs) != 0 {
		t.Fatalf("faux positif encore listé : %v", fs)
	}
	if fs, _ := web.Findings(ctx, FindingFilter{Dismissed: true}); len(fs) != 1 || fs[0].Status != StatusFalsePositive {
		t.Fatalf("écartés : %v", fs)
	}

	// Écriture du collecteur : la lecture suivante attend le nouveau calcul, dans sa borne
	// (l'ancien instantané n'est servi que si un recalcul vient d'avoir lieu).
	if err := collector.UpsertVuln(ctx, Vuln{ID: "GHSA-2", Summary: "y", Severity: "CRITICAL"}); err != nil {
		t.Fatal(err)
	}
	if err := collector.SetPackageVulns(ctx, PkgKey{"npm", "lodash", "4.17.15"}, []PkgVuln{{VulnID: "GHSA-1"}, {VulnID: "GHSA-2"}}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		fs, err := web.Findings(ctx, FindingFilter{})
		if err != nil {
			t.Fatal(err)
		}
		if len(fs) == 1 && fs[0].VulnID == "GHSA-2" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("la nouvelle faille n'apparaît pas : %v", fs)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestDataGenerationTriggers(t *testing.T) {
	ctx := context.Background()
	_, collector := cacheFixture(t)
	g0, _ := collector.DataGeneration(ctx)
	if err := collector.SetMeta(ctx, "x", "y"); err != nil {
		t.Fatal(err)
	}
	if g, _ := collector.DataGeneration(ctx); g != g0 {
		t.Fatal("meta ne doit pas changer la génération")
	}
	if err := collector.SetCriticality(ctx, "n/app", CriticalityHigh); err != nil {
		t.Fatal(err)
	}
	if g, _ := collector.DataGeneration(ctx); g == g0 {
		t.Fatal("la criticité doit changer la génération")
	}
}

// Le plan d'action dépend des dernières versions vérifiées (« déjà à jour » fait sortir
// une action de la liste) : en écrire doit invalider l'instantané en cache.
func TestDataGenerationFollowsLatestVersions(t *testing.T) {
	ctx := context.Background()
	_, collector := cacheFixture(t)
	g0, _ := collector.DataGeneration(ctx)
	rows := []LatestVersion{{Kind: "chart", Name: "gatus", Current: "1.5.0", Latest: "1.5.0"}}
	if err := collector.ReplaceLatestVersions(ctx, "charts", rows); err != nil {
		t.Fatal(err)
	}
	if g, _ := collector.DataGeneration(ctx); g == g0 {
		t.Fatal("une version vérifiée doit changer la génération")
	}
}

func TestPriorityFormula(t *testing.T) {
	for _, c := range []struct {
		score   float64
		sev     string
		kev     bool
		epss    float64
		exposed bool
		crit    string
		want    int
	}{
		{9.8, "CRITICAL", false, 0, false, CriticalityNormal, 39},
		{0, "HIGH", false, 0, false, CriticalityNormal, 30},
		{9.8, "CRITICAL", true, 0.9, true, CriticalityHigh, 100},
		{0, "LOW", false, 0, false, CriticalityLow, 0},
		{0, "", false, 0.25, false, CriticalityNormal, 26},
		{5.3, "MEDIUM", false, 0, true, CriticalityNormal, 31},
	} {
		if got := priority(c.score, c.sev, c.kev, c.epss, c.exposed, c.crit); got != c.want {
			t.Errorf("%+v : %d, attendu %d", c, got, c.want)
		}
	}
}

func TestSnapshotOrder(t *testing.T) {
	ctx := context.Background()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	pkgs := []Pkg{{Ecosystem: "npm", Name: "b", Version: "1"}, {Ecosystem: "npm", Name: "a", Version: "1"}, {Ecosystem: "npm", Name: "a", Version: "2"}}
	if err := st.ReplacePackages(ctx, "img", pkgs, ""); err != nil {
		t.Fatal(err)
	}
	var ts []Target
	for _, n := range []string{"zeta", "alpha", "mid"} {
		ts = append(ts, Target{ID: "n/" + n, Kind: "container", Name: n, Source: "img", CoolifyGit: "x"})
	}
	if err := st.SyncTargets(ctx, "n", ts, ""); err != nil {
		t.Fatal(err)
	}
	for i, sev := range []string{"HIGH", "HIGH", "LOW", "CRITICAL"} {
		id := fmt.Sprintf("V-%d", i)
		if err := st.UpsertVuln(ctx, Vuln{ID: id, Severity: sev}); err != nil {
			t.Fatal(err)
		}
		for _, p := range pkgs {
			if err := st.SetPackageVulns(ctx, PkgKey{p.Ecosystem, p.Name, p.Version}, []PkgVuln{{VulnID: "V-0"}, {VulnID: id}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	sn, err := st.buildSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(sn.findings) < 10 {
		t.Fatalf("%d constats", len(sn.findings))
	}
	for i := 1; i < len(sn.findings); i++ {
		if compareFindings(&sn.findings[i-1], &sn.findings[i]) > 0 {
			t.Fatalf("ordre rompu en %d : %+v puis %+v", i, sn.findings[i-1], sn.findings[i])
		}
	}
}

// Après une analyse, les alertes, la veille des correctifs et l'historique lisent tous les
// constats sans que rien ne change entre-temps : un seul instantané doit les servir.
func TestPinnedSnapshotIsBuiltOnce(t *testing.T) {
	ctx := context.Background()
	_, collector := cacheFixture(t) // le collecteur n'a pas de cache
	n0 := collector.SnapshotBuilds()
	pinned := collector.PinSnapshot(ctx)
	for range 3 {
		if _, err := collector.Findings(pinned, FindingFilter{All: true}); err != nil {
			t.Fatal(err)
		}
	}
	if n := collector.SnapshotBuilds() - n0; n != 1 {
		t.Fatalf("%d construction(s) pour 3 lectures, attendu 1", n)
	}
	// Une écriture qui touche les constats invalide l'instantané épinglé.
	if err := collector.SetCriticality(ctx, "n/app", CriticalityHigh); err != nil {
		t.Fatal(err)
	}
	if _, err := collector.Findings(pinned, FindingFilter{All: true}); err != nil {
		t.Fatal(err)
	}
	if n := collector.SnapshotBuilds() - n0; n != 2 {
		t.Fatalf("%d constructions après une écriture, attendu 2", n)
	}
	// Sans épinglage, chaque lecture reste fraîche.
	for range 2 {
		_, _ = collector.Findings(ctx, FindingFilter{All: true})
	}
	if n := collector.SnapshotBuilds() - n0; n != 4 {
		t.Fatalf("%d constructions, attendu 4 (lecture non épinglée toujours fraîche)", n)
	}
}

// Pendant une analyse, le collecteur écrit en continu : le dashboard ne recalcule pas son
// instantané à chaque écriture (100 ms de CPU chacun), mais au plus une fois par intervalle,
// et pas moins : une écriture finit toujours par se voir sans nouvelle visite.
func TestBackgroundRebuildIsThrottled(t *testing.T) {
	ctx := context.Background()
	old := minRebuildGap
	minRebuildGap = 800 * time.Millisecond
	t.Cleanup(func() { minRebuildGap = old })
	web, collector := cacheFixture(t)
	if _, err := web.Findings(ctx, FindingFilter{}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(minRebuildGap + 50*time.Millisecond) // le premier calcul n'est plus « récent »
	b0 := web.SnapshotBuilds()
	// Rafale d'écritures du collecteur pendant 1,6 s, avec des lectures entre chacune.
	end := time.Now().Add(1600 * time.Millisecond)
	for i := 0; time.Now().Before(end); i++ {
		if err := collector.SetMeta(ctx, "x", strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
		if err := collector.UpsertVuln(ctx, Vuln{ID: fmt.Sprintf("GHSA-n%d", i), Summary: "x", Severity: "LOW", Score: 1}); err != nil {
			t.Fatal(err)
		}
		_, _ = web.Findings(ctx, FindingFilter{})
		time.Sleep(40 * time.Millisecond)
	}
	if n := web.SnapshotBuilds() - b0; n > 3 {
		t.Fatalf("%d recalculs pendant la rafale, attendu au plus 3 (un par intervalle)", n)
	}
	// Sans autre visite, le recalcul différé a lieu : la dernière écriture finit par se voir.
	if err := collector.SetPackageVulns(ctx, PkgKey{"npm", "lodash", "4.17.15"}, []PkgVuln{{VulnID: "GHSA-1"}, {VulnID: "GHSA-n3"}}); err != nil {
		t.Fatal(err)
	}
	_, _ = web.Findings(ctx, FindingFilter{}) // une visite déclenche
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if fs, _ := web.Findings(ctx, FindingFilter{}); len(fs) == 2 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("l'écriture n'est jamais devenue visible")
}

// Une page n'attend pas un calcul plus que sa borne : sans instantané, ErrSnapshotPending ;
// après une écriture locale, l'instantané précédent.
func TestSnapshotWait(t *testing.T) {
	ctx := context.Background()
	web, _ := cacheFixture(t)
	web.cache.building.Lock() // un calcul qui n'en finit pas
	t0 := time.Now()
	_, err := web.Findings(WithSnapshotWait(ctx, 50*time.Millisecond), FindingFilter{})
	if !errors.Is(err, ErrSnapshotPending) || time.Since(t0) > time.Second {
		t.Fatalf("premier calcul en cours : %v après %v", err, time.Since(t0))
	}
	web.cache.building.Unlock()
	if fs, err := web.Findings(WithSnapshotWait(ctx, 5*time.Second), FindingFilter{}); err != nil || len(fs) != 1 {
		t.Fatalf("calcul fini : %v %v", fs, err)
	}

	if err := web.SetTriage(ctx, "n/app", "GHSA-1", StatusFalsePositive, "pas utilisé", time.Time{}); err != nil {
		t.Fatal(err)
	}
	// Après une écriture locale, la borne passe à LocalWriteWait : le calcul est attendu.
	web.cache.building.Lock()
	go func() { time.Sleep(100 * time.Millisecond); web.cache.building.Unlock() }()
	bctx := WithSnapshotWait(ctx, 50*time.Millisecond)
	if fs, err := web.Findings(bctx, FindingFilter{}); err != nil || len(fs) != 0 || SnapshotStale(bctx) {
		t.Fatalf("écriture locale : le calcul attendu au-delà de la borne d'une page, %v %v", fs, err)
	}
	// Au-delà de LocalWriteWait, l'instantané précédent, et SnapshotStale le dit.
	old := LocalWriteWait
	LocalWriteWait = 50 * time.Millisecond
	defer func() { LocalWriteWait = old }()
	if err := web.SetTriage(ctx, "n/app", "GHSA-1", StatusOpen, "", time.Time{}); err != nil {
		t.Fatal(err)
	}
	web.cache.building.Lock()
	bctx = WithSnapshotWait(ctx, 50*time.Millisecond)
	fs, err := web.Findings(bctx, FindingFilter{})
	web.cache.building.Unlock()
	if err != nil || len(fs) != 0 || !SnapshotStale(bctx) {
		t.Fatalf("écriture locale, calcul bloqué : l'instantané précédent, signalé, attendu : %v %v %v", fs, err, SnapshotStale(bctx))
	}
	// Sans borne (API, MCP), la lecture attend le calcul et voit l'écriture.
	if fs, err := web.Findings(ctx, FindingFilter{}); err != nil || len(fs) != 1 {
		t.Fatalf("sans borne : %v %v", fs, err)
	}
}

// QA v0.15.0 : une écriture du collecteur se voit dès la page suivante, et toutes les lectures
// d'une même page voient le même instantané (l'Aperçu ne dit pas « 1 geste urgent » quand À
// faire, affiché juste après, en compte 4).
func TestCollectorWriteSeenByNextPage(t *testing.T) {
	ctx := context.Background()
	old := minRebuildGap
	minRebuildGap = 100 * time.Millisecond
	t.Cleanup(func() { minRebuildGap = old })
	web, collector := cacheFixture(t)
	count := func(page context.Context) int {
		t.Helper()
		fs, err := web.Findings(page, FindingFilter{})
		if err != nil {
			t.Fatal(err)
		}
		return len(fs)
	}
	if n := count(WithSnapshotWait(ctx, 1500*time.Millisecond)); n != 1 {
		t.Fatalf("première page : %d constats", n)
	}
	time.Sleep(minRebuildGap) // le dernier calcul date : le collecteur n'écrit pas en continu
	// Le collecteur écrit : la page suivante le montre, sans attendre une autre visite.
	if err := collector.UpsertVuln(ctx, Vuln{ID: "GHSA-2", Summary: "y", Severity: "CRITICAL"}); err != nil {
		t.Fatal(err)
	}
	if err := collector.SetPackageVulns(ctx, PkgKey{"npm", "lodash", "4.17.15"}, []PkgVuln{{VulnID: "GHSA-1"}, {VulnID: "GHSA-2"}}); err != nil {
		t.Fatal(err)
	}
	page := WithSnapshotWait(ctx, 1500*time.Millisecond)
	if n := count(page); n != 2 {
		t.Fatalf("page suivant l'écriture du collecteur : %d constats, attendu 2", n)
	}
	// Une écriture pendant le rendu de cette page ne la coupe pas en deux : ses autres lectures
	// gardent son instantané ; la page suivante voit l'écriture.
	if err := collector.UpsertVuln(ctx, Vuln{ID: "GHSA-3", Summary: "z", Severity: "LOW", Score: 1}); err != nil {
		t.Fatal(err)
	}
	if err := collector.SetPackageVulns(ctx, PkgKey{"npm", "lodash", "4.17.15"}, []PkgVuln{{VulnID: "GHSA-1"}, {VulnID: "GHSA-2"}, {VulnID: "GHSA-3"}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if n := count(page); n != 2 {
		t.Fatalf("seconde lecture de la même page : %d constats, attendu 2 (son instantané)", n)
	}
	if n := count(WithSnapshotWait(ctx, 1500*time.Millisecond)); n != 3 {
		t.Fatalf("page suivante : %d constats, attendu 3", n)
	}

	// Pendant une analyse, le collecteur écrit en continu : juste après un calcul, une page
	// n'attend pas le suivant, elle sert l'instantané en cours ; il suit seul, sans visite.
	if err := collector.SetPackageVulns(ctx, PkgKey{"npm", "lodash", "4.17.15"}, []PkgVuln{{VulnID: "GHSA-1"}}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	if n := count(WithSnapshotWait(ctx, 1500*time.Millisecond)); n != 3 || time.Since(t0) > minRebuildGap/2 {
		t.Fatalf("pendant l'analyse : %d constats en %v, attendu l'instantané en cours (3) sans attente", n, time.Since(t0))
	}
	time.Sleep(3 * minRebuildGap)
	if n := count(WithSnapshotWait(ctx, 1500*time.Millisecond)); n != 1 {
		t.Fatalf("après le calcul différé : %d constats, attendu 1", n)
	}
}
