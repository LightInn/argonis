package collector

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/docker"
	"github.com/LightInn/argonis/internal/ingest"
	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/notify"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// budgetWriteLock : durée maximale d'une transaction d'écriture sur le banc, et de l'attente
// d'une écriture de l'autre processus. Le dashboard et le collecteur sont deux processus et
// SQLite n'a qu'un écrivain : au-delà, l'autre attend (le dashboard ne démarrait plus pendant
// un tour du collecteur). Mesures sur un poste de développement, avant → après la découpe en
// lots : transaction la plus longue 430 → 210 ms, attente la plus longue 630 → 290 ms. La
// marge couvre une CI plus lente ; en production, sur un disque lent, tout s'allonge d'autant.
const budgetWriteLock = 2 * time.Second

// maxSteadyWrites : écritures d'un tour où rien n'a changé (début, progression et fin de
// l'analyse, date de l'inventaire de l'hôte). Avant : 15 628, tous les liens paquet-faille.
const maxSteadyWrites = 20

// lockBench : le parc du banc, une base, le collecteur et le dashboard (deux connexions,
// comme deux processus : les verrous entre eux sont ceux de SQLite).
type lockBench struct {
	t         *testing.T
	fleet     *storetest.Fleet
	coll, web *store.Store
	probe     *store.Store // troisième connexion : l'autre processus, vu de l'extérieur
	ctr, wtr  *store.WriteTrace
	c         *Collector
	hooks     *httptest.Server
	worst     []phaseWrite
	waits     []phaseWait
}

type phaseWait struct {
	phase string
	wait  time.Duration
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// probe écrit une ligne toutes les 50 ms jusqu'à stop et rend la plus longue attente : ce que
// subit l'autre processus (une demande du dashboard, l'envoi d'un secondaire) pendant que
// celui-ci écrit. Des milliers de transactions courtes enchaînées l'affament autant qu'une
// longue : SQLite ne sonde le verrou libéré qu'à intervalles (jusqu'à 100 ms).
func probe(st *store.Store, stop <-chan struct{}, out chan<- time.Duration) {
	var worst time.Duration
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			out <- worst
			return
		case <-tick.C:
		}
		start := time.Now()
		_ = st.SetMeta(context.Background(), "bench_probe", start.String())
		worst = max(worst, time.Since(start))
	}
}

type phaseWrite struct {
	store.WriteSpan

	phase string
}

// fleetRuntime : les conteneurs du principal ; l'export d'une image écrit son identifiant.
type fleetRuntime struct{ f *storetest.Fleet }

func (r fleetRuntime) Containers(context.Context) ([]docker.Container, error) {
	var out []docker.Container
	for _, c := range r.f.Local {
		out = append(out, docker.Container{Name: c.Name, Image: c.Image, ImageID: c.ImageID, State: c.State, PublicPorts: c.PublicPorts})
	}
	return out, nil
}

func (fleetRuntime) SaveImage(_ context.Context, id, dir string) (string, error) {
	p := filepath.Join(dir, strings.TrimPrefix(id, "sha256:")+".tar")
	return p, os.WriteFile(p, []byte(id), 0o600)
}

// fleetIntel : un catalogue KEV et des scores EPSS pour toutes les CVE demandées.
type fleetIntel struct{}

func (fleetIntel) KEVCatalog(context.Context) ([]intel.KEV, error) {
	out := make([]intel.KEV, 1500)
	for i := range out {
		out[i] = intel.KEV{CVE: fmt.Sprintf("CVE-%d-%05d", 2020+i%6, i*4), Name: "exploitée", Added: "2026-01-01"}
	}
	return out, nil
}

func (fleetIntel) Scores(_ context.Context, cves []string) ([]intel.EPSS, error) {
	out := make([]intel.EPSS, len(cves))
	for i, c := range cves {
		out[i] = intel.EPSS{CVE: c, Score: float64(i%100) / 1000, Percentile: float64(i%100) / 100, Date: "2026-12-01"}
	}
	return out, nil
}

func toInventory(ps []report.Package) []inventory.Package {
	out := make([]inventory.Package, len(ps))
	for i, p := range ps {
		out[i] = inventory.Package{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, Location: p.Location, DevOnly: p.DevOnly, Dep: p.Dep}
	}
	return out
}

func newLockBench(t *testing.T) *lockBench {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "argonis.db")
	b := &lockBench{t: t, fleet: storetest.NewFleet(1), ctr: &store.WriteTrace{}, wtr: &store.WriteTrace{}}
	var err error
	if b.coll, err = store.Open(ctx, path); err != nil {
		t.Fatal(err)
	}
	if b.web, err = store.Open(ctx, path); err != nil {
		t.Fatal(err)
	}
	if b.probe, err = store.Open(ctx, path); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.coll.Close(); _ = b.web.Close(); _ = b.probe.Close() })
	secret, _, err := b.web.CreateJoinToken(ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.web.JoinNode(ctx, secret, b.fleet.Secondary.Node, "clé", "test"); err != nil {
		t.Fatal(err)
	}
	b.coll.TraceWrites(b.ctr)
	b.web.TraceWrites(b.wtr)
	b.hooks = httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(b.hooks.Close)
	b.c = &Collector{
		Store: b.coll, OSV: b.fleet, Node: b.fleet.Primary, Version: "test", Interval: time.Hour,
		Intel: fleetIntel{}, KEV: true, EPSS: true,
		Notifier: &notify.Notifier{Store: b.coll, Sender: notify.NewSender("test"), Hooks: []notify.Hook{{Kind: notify.JSON, URL: b.hooks.URL}}},
	}
	tmp := t.TempDir()
	b.c.Inventorier = Inventorier{
		Runtime: fleetRuntime{b.fleet}, HostRoot: tmp, HostName: b.fleet.Primary, TmpDir: tmp,
		ScanHost: func(context.Context, string) ([]inventory.Package, error) { return toInventory(b.fleet.Host), nil },
		ScanImage: func(_ context.Context, tar string) ([]inventory.Package, error) {
			id, err := os.ReadFile(tar)
			if err != nil {
				return nil, err
			}
			return toInventory(b.fleet.Images[string(id)]), nil
		},
	}
	return b
}

// phase exécute f, relève ses écritures et en rend le nombre.
func (b *lockBench) phase(name string, f func(context.Context) error) int {
	b.t.Helper()
	b.ctr.Reset()
	b.wtr.Reset()
	start := time.Now()
	stop := make(chan struct{})
	waits := make(chan time.Duration, 1)
	go probe(b.probe, stop, waits)
	err := f(b.t.Context())
	took := time.Since(start)
	close(stop)
	wait := <-waits
	if err != nil {
		b.t.Fatalf("%s : %v", name, err)
	}
	b.waits = append(b.waits, phaseWait{name, wait})
	var n int
	var sum, longest time.Duration
	for _, tr := range []*store.WriteTrace{b.ctr, b.wtr} {
		for _, s := range tr.Spans() {
			n++
			sum += s.Took
			longest = max(longest, s.Took)
			b.worst = append(b.worst, phaseWrite{s, name})
		}
	}
	b.t.Logf("%-38s %6.1f s  %6d écritures, verrou tenu %6.2f s en tout, %5.0f ms au plus ; l'autre processus attend %5.0f ms au plus",
		name, took.Seconds(), n, sum.Seconds(), ms(longest), ms(wait))
	for _, tr := range []*store.WriteTrace{b.ctr, b.wtr} {
		for i, w := range tr.Totals() {
			if i == 4 {
				break
			}
			b.t.Logf("    %-60s ×%-6d %7.2f s, %5.0f ms au plus", w.Origin, w.Count, w.Total.Seconds(), ms(w.Max))
		}
	}
	return n
}

// ingestSecondary : le dashboard reçoit l'envoi du secondaire, comme internal/link.
func (b *lockBench) ingestSecondary(ctx context.Context, r report.Report) error {
	if err := ingest.Apply(ctx, b.web, r.Node, store.RoleSecondary, r); err != nil {
		return err
	}
	return b.web.RequestScan(ctx, KindMatch)
}

// steady : l'envoi d'un secondaire dont rien n'a changé (il n'envoie que les images inconnues).
func steady(r report.Report) report.Report {
	r.Images = map[string]report.Inventory{}
	return r
}

// TestWriteLocks est le banc des verrous d'écriture : un parc réaliste traverse le collecteur
// (inventaire, rapprochement OSV, renseignements, alertes, historique) et l'ingestion d'un
// secondaire, et chaque transaction d'écriture est chronométrée. Aucune ne doit dépasser
// budgetWriteLock. `go test ./internal/collector -run TestWriteLocks -v` liste les dix plus longues.
func TestWriteLocks(t *testing.T) {
	if testing.Short() {
		t.Skip("banc des verrous : parc de 15 000 paquets, ignoré avec -short")
	}
	b := newLockBench(t)
	f := b.fleet
	b.phase("premier tour du principal", func(ctx context.Context) error { return b.c.Run(ctx, KindFull) })
	b.phase("premier envoi du secondaire", func(ctx context.Context) error { return b.ingestSecondary(ctx, f.Secondary) })
	b.phase("rapprochement après l'envoi", func(ctx context.Context) error { return b.c.Run(ctx, KindMatch) })
	b.counts()
	gen := b.gen()
	if n := b.phase("tour complet, rien n'a changé", func(ctx context.Context) error { return b.c.Run(ctx, KindFull) }); n > maxSteadyWrites {
		t.Errorf("un tour où rien n'a changé fait %d écritures (au plus %d : l'analyse elle-même et sa progression)", n, maxSteadyWrites)
	}
	if g := b.gen(); g != gen {
		t.Errorf("un tour où rien n'a changé a modifié les données des constats (génération %d → %d) : le dashboard recalcule tout", gen, g)
	}
	gen = b.gen()
	if n := b.phase("envoi du secondaire, rien n'a changé", func(ctx context.Context) error { return b.ingestSecondary(ctx, steady(f.Secondary)) }); n > 5 {
		t.Errorf("un envoi où rien n'a changé fait %d écritures (au plus 5)", n)
	}
	if g := b.gen(); g != gen {
		t.Errorf("un envoi où rien n'a changé a modifié les données des constats (génération %d → %d)", gen, g)
	}
	// apt upgrade : une version change, le nombre de paquets non. Le dashboard doit le voir.
	f.Host[5].Version += "+deb12u1"
	gen = b.gen()
	b.phase("tour complet, un paquet de l'hôte mis à jour", func(ctx context.Context) error { return b.c.Run(ctx, KindFull) })
	if g := b.gen(); g == gen {
		t.Error("un paquet de l'hôte mis à jour n'a pas changé la génération des données : le dashboard ne le voit pas")
	}
	f.Touch(3000, time.Now().UTC())
	b.phase("tour complet, 3 000 fiches modifiées", func(ctx context.Context) error { return b.c.Run(ctx, KindFull) })

	// Les deux processus en même temps : le collecteur ne perd aucune écriture.
	f.Touch(3000, time.Now().UTC().Add(time.Minute))
	b.phase("tour et envoi complet en même temps", func(ctx context.Context) error {
		var wg sync.WaitGroup
		var ierr error
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := f.Secondary
			r.Images = map[string]report.Inventory{}
			for id, inv := range f.Secondary.Images { // images reconstruites : tout est réécrit
				r.Images[id] = inv
			}
			ierr = b.ingestSecondary(ctx, r)
		}()
		err := b.c.Run(ctx, KindFull)
		wg.Wait()
		if err != nil {
			return err
		}
		if ierr != nil {
			return fmt.Errorf("envoi : %w", ierr)
		}
		return b.lastScanOK(ctx)
	})
	b.report()
}

// counts note la taille du parc dans le journal du test.
func (b *lockBench) counts() {
	ctx := b.t.Context()
	fs, err := b.coll.Findings(ctx, store.FindingFilter{All: true, Limit: 1 << 30})
	if err != nil {
		b.t.Fatal(err)
	}
	keys, err := b.coll.UniquePackages(ctx)
	if err != nil {
		b.t.Fatal(err)
	}
	ov, err := b.coll.Overview(ctx)
	if err != nil {
		b.t.Fatal(err)
	}
	var svcs int
	for _, node := range []string{b.fleet.Primary, b.fleet.Secondary.Node} {
		hs, err := b.coll.HostServices(ctx, ingest.TargetID(node, store.KindHost, ""))
		if err != nil {
			b.t.Fatal(err)
		}
		svcs += len(hs)
	}
	if svcs == 0 {
		b.t.Error("aucun service de l'hôte enregistré : le banc ne surveille plus ReplaceServices")
	}
	b.t.Logf("parc : %d cibles, %d paquets distincts, %d fiches, %d constats, %d services", len(ov.Targets), len(keys), b.fleet.Vulns(), len(fs), svcs)
}

func (b *lockBench) gen() int64 {
	g, err := b.coll.DataGeneration(b.t.Context())
	if err != nil {
		b.t.Fatal(err)
	}
	return g
}

// lastScanOK : la dernière analyse a réussi sans fiche perdue.
func (b *lockBench) lastScanOK(ctx context.Context) error {
	scans, err := b.coll.Scans(ctx, store.WholeFleet, 1)
	if err != nil || len(scans) == 0 {
		return err
	}
	if s := scans[0]; s.Status != "ok" || s.Message != "" {
		return fmt.Errorf("analyse %s : %s", s.Status, s.Message)
	}
	return nil
}

// report liste les dix écritures les plus longues et les compare au budget.
func (b *lockBench) report() {
	ws := b.worst
	slices.SortStableFunc(ws, func(a, b phaseWrite) int { return cmp.Compare(b.Took, a.Took) })
	b.t.Log("dix écritures les plus longues :")
	for i, w := range ws {
		if i == 10 {
			break
		}
		b.t.Logf("  %5.0f ms  %-60s (%s)", ms(w.Took), w.Origin, w.phase)
	}
	var worstWait phaseWait
	for _, w := range b.waits {
		if w.wait > worstWait.wait {
			worstWait = w
		}
	}
	b.t.Logf("plus longue attente de l'autre processus : %.0f ms (%s)", ms(worstWait.wait), worstWait.phase)
	if worstWait.wait > budgetWriteLock {
		b.t.Errorf("l'autre processus a attendu %s pour écrire (%s) : budget %s", worstWait.wait.Round(time.Millisecond), worstWait.phase, budgetWriteLock)
	}
	if len(ws) > 0 && ws[0].Took > budgetWriteLock {
		b.t.Errorf("transaction d'écriture de %s (%s, %s) : budget %s", ws[0].Took.Round(time.Millisecond), ws[0].Origin, ws[0].phase, budgetWriteLock)
	}
}
