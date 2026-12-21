package secondary

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/collector"
	"github.com/LightInn/argonis/internal/docker"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/link"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// fakeRuntime présente n conteneurs, chacun sur sa propre image.
type fakeRuntime struct{ n int }

func (f fakeRuntime) Containers(context.Context) ([]docker.Container, error) {
	var out []docker.Container
	for i := range f.n {
		out = append(out, docker.Container{
			Name: fmt.Sprintf("app%d", i), Image: fmt.Sprintf("app%d:1", i),
			ImageID: fmt.Sprintf("sha256:%02d", i), State: "running",
		})
	}
	return out, nil
}

func (fakeRuntime) SaveImage(_ context.Context, id, dir string) (string, error) {
	p := filepath.Join(dir, strings.TrimPrefix(id, "sha256:")+".tar")
	return p, os.WriteFile(p, nil, 0o600)
}

type primary struct {
	st      *store.Store
	reports atomic.Int32
	client  *link.Client
}

// startPrimary lance un principal de test et y enregistre la machine « vps2 ».
func startPrimary(t *testing.T) *primary {
	t.Helper()
	ctx := context.Background()
	st := storetest.Open(t)
	cert, pin, err := link.LoadOrCreateCert(filepath.Join(t.TempDir(), "tls"))
	if err != nil {
		t.Fatal(err)
	}
	p := &primary{st: st}
	h := (&link.Server{Store: st, Version: "v0.0.1"}).Handler()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/report" {
			p.reports.Add(1)
		}
		h.ServeHTTP(w, r)
	}))
	srv.TLS = link.ServerTLS(cert)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	key, err := link.LoadOrCreateKey(filepath.Join(t.TempDir(), "node.key"))
	if err != nil {
		t.Fatal(err)
	}
	p.client = link.NewClient(srv.URL, pin, "vps2", key)
	secret, _, err := st.CreateJoinToken(ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.client.Join(ctx, secret, "test"); err != nil {
		t.Fatal(err)
	}
	return p
}

func newAgent(t *testing.T, p *primary, images int, hostScans *atomic.Int32, scanImage func(context.Context, string) ([]inventory.Package, error)) *Agent {
	t.Helper()
	return &Agent{
		Inventorier: collector.Inventorier{
			Runtime: fakeRuntime{images}, HostName: "vps2", TmpDir: t.TempDir(),
			ScanHost: func(context.Context, string) ([]inventory.Package, error) {
				hostScans.Add(1)
				return []inventory.Package{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11"}}, nil
			},
			ScanImage: scanImage,
		},
		Client: p.client, Version: "test", Interval: time.Hour,
	}
}

func npm(context.Context, string) ([]inventory.Package, error) {
	return []inventory.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"}}, nil
}

func TestRunOnceSendsHostFirstThenImageBatches(t *testing.T) {
	ctx := context.Background()
	p := startPrimary(t)
	var hostScans atomic.Int32
	a := newAgent(t, p, 12, &hostScans, npm)
	if err := a.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	// Hôte et conteneurs, puis 12 images par lots de 5 : 5, 5, 2.
	if got := p.reports.Load(); got != 4 {
		t.Fatalf("%d envois, 4 attendus", got)
	}
	if got := hostScans.Load(); got != 1 {
		t.Fatalf("hôte lu %d fois dans un tour, une seule attendue", got)
	}
	ids := make([]string, 12)
	for i := range ids {
		ids[i] = fmt.Sprintf("sha256:%02d", i)
	}
	if missing, err := p.client.Missing(ctx, ids); err != nil || len(missing) != 0 {
		t.Fatalf("toutes les images doivent être reçues : %v %v", missing, err)
	}
	host, err := p.st.TargetSummary(ctx, "vps2/host")
	if err != nil || host.Packages != 1 {
		t.Fatalf("la cible hôte doit rester après les lots d'images : %+v %v", host, err)
	}
	// Tour suivant : rien à analyser, un seul envoi.
	p.reports.Store(0)
	if err := a.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if got := p.reports.Load(); got != 1 {
		t.Fatalf("%d envois sans image nouvelle, 1 attendu", got)
	}
}

func TestInterruptedRoundKeepsWhatWasSent(t *testing.T) {
	ctx := context.Background()
	p := startPrimary(t)
	var hostScans atomic.Int32
	var scanned atomic.Int32
	cctx, cancel := context.WithCancel(ctx)
	a := newAgent(t, p, 12, &hostScans, func(ctx context.Context, tar string) ([]inventory.Package, error) {
		if scanned.Add(1) == 7 { // coupure au milieu du deuxième lot
			cancel()
			return nil, ctx.Err()
		}
		return npm(ctx, tar)
	})
	if err := a.RunOnce(cctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("coupure attendue : %v", err)
	}
	// La machine est déjà visible, avec son premier lot.
	nodes, _ := p.st.Nodes(ctx, store.WholeFleet)
	if len(nodes) != 1 || nodes[0].LastSeen.IsZero() {
		t.Fatalf("la machine doit avoir envoyé avant la coupure : %+v", nodes)
	}
	scanned.Store(0)
	if err := a.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	// Les 5 premières images ne sont pas refaites.
	if got := scanned.Load(); got != 7 {
		t.Fatalf("%d images analysées après la coupure, 7 attendues", got)
	}
}

func TestReportErrorKeepsNodeSilent(t *testing.T) {
	ctx := context.Background()
	p := startPrimary(t)
	if err := p.client.ReportError(ctx, "v9", errors.New("inventaire de l'hôte: disque illisible")); err != nil {
		t.Fatal(err)
	}
	nodes, _ := p.st.Nodes(ctx, store.WholeFleet)
	if len(nodes) != 1 || !nodes[0].LastSeen.IsZero() || !strings.Contains(nodes[0].LastError, "disque illisible") || nodes[0].Version != "v9" {
		t.Fatalf("échec mal noté : %+v", nodes)
	}

	// Un principal plus ancien ne connaît pas ce point d'entrée : pas d'erreur.
	old := httptest.NewTLSServer(http.NotFoundHandler())
	defer old.Close()
	c := link.NewClient(old.URL, link.Fingerprint(old.Certificate().Raw), "vps2", p.client.Key)
	if err := c.ReportError(ctx, "v9", errors.New("x")); err != nil {
		t.Fatalf("404 doit être ignoré : %v", err)
	}
}

// Une tâche demandée depuis le dashboard est remise au secondaire, exécutée, et son
// issue revient au principal.
func TestTasksFromPrimary(t *testing.T) {
	ctx := context.Background()
	p := startPrimary(t)
	var hostScans atomic.Int32
	a := newAgent(t, p, 2, &hostScans, npm)
	restarted := 0
	a.Restart = func(context.Context) error { restarted++; return nil }
	a.Update = func(context.Context) error { return errors.New("systemd-run absent") }

	run := func(kind string) store.NodeTask {
		t.Helper()
		if _, err := p.st.RequestNodeTask(ctx, "vps2", kind); err != nil {
			t.Fatal(err)
		}
		task, err := p.client.Poll(ctx, "test")
		if err != nil || task == nil || task.Kind != kind {
			t.Fatalf("tâche %s non remise : %+v %v", kind, task, err)
		}
		a.do(ctx, *task)
		nodes, _ := p.st.Nodes(ctx, store.WholeFleet)
		return *nodes[0].Task
	}
	if got := run(store.TaskScan); got.Status != store.TaskOK || p.reports.Load() == 0 {
		t.Fatalf("scan : %+v, %d envois", got, p.reports.Load())
	}
	if got := run(store.TaskRestart); got.Status != store.TaskOK || restarted != 1 {
		t.Fatalf("redémarrage : %+v (%d)", got, restarted)
	}
	if got := run(store.TaskUpdate); got.Status != store.TaskError || !strings.Contains(got.Message, "systemd-run absent") {
		t.Fatalf("l'échec du lancement doit remonter : %+v", got)
	}
	if task, err := p.client.Poll(ctx, "test"); err != nil || task != nil {
		t.Fatalf("plus rien à faire : %+v %v", task, err)
	}
	nodes, _ := p.st.Nodes(ctx, store.WholeFleet)
	if !nodes[0].Controllable(time.Now()) {
		t.Fatal("le secondaire vient de passer : il doit être pilotable")
	}

	// Un principal plus ancien ne pilote pas : le secondaire le sait et n'insiste pas.
	old := httptest.NewTLSServer(http.NotFoundHandler())
	defer old.Close()
	c := link.NewClient(old.URL, link.Fingerprint(old.Certificate().Raw), "vps2", p.client.Key)
	if _, err := c.Poll(ctx, "test"); !errors.Is(err, link.ErrNoTasks) {
		t.Fatalf("404 : %v", err)
	}
}

// Avant le premier inventaire (qui peut durer, ou échouer), le secondaire se signale : le
// principal sait que le service tourne, et dans quelle version.
func TestHelloBeforeFirstInventory(t *testing.T) {
	ctx := context.Background()
	p := startPrimary(t)
	var hostScans atomic.Int32
	a := newAgent(t, p, 0, &hostScans, npm)
	a.Version = "v0.10.0"
	if polling, next := a.hello(ctx); !polling || !next.IsZero() {
		t.Fatalf("pilotage %v, prochain inventaire %v : attendu actif, tout de suite", polling, next)
	}
	nodes, _ := p.st.Nodes(ctx, store.WholeFleet)
	if nodes[0].LastPoll.IsZero() || nodes[0].Version != "v0.10.0" || !nodes[0].LastSeen.IsZero() || hostScans.Load() != 0 {
		t.Errorf("le principal doit voir le secondaire avant tout inventaire : %+v", nodes[0])
	}
	if hint := nodes[0].SilenceHint(time.Now()); !strings.Contains(hint, "premier inventaire est en cours") {
		t.Errorf("explication : %q", hint)
	}
}

// Un tour en échec n'enferme pas le secondaire dans sa version : il tente, une fois par
// démarrage, de suivre celle du principal.
func TestFollowPrimaryAfterFailedRound(t *testing.T) {
	ctx := context.Background()
	p := startPrimary(t)
	var hostScans atomic.Int32
	a := newAgent(t, p, 0, &hostScans, npm)
	a.Version, a.Client.PrimaryVersion = "v0.0.0", "v0.0.1"
	followed := 0
	a.Follow = func(context.Context) error { followed++; return nil }
	if err := p.st.RevokeNode(ctx, "vps2"); err != nil { // le principal refuse les envois
		t.Fatal(err)
	}
	a.round(ctx)
	a.round(ctx)
	if followed != 1 {
		t.Errorf("mise à jour tentée %d fois, attendu une seule", followed)
	}
}
