package collector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/incus"
	"github.com/LightInn/argonis/internal/intrusion"
	"github.com/LightInn/argonis/internal/intrusion/intrusiontest"
	"github.com/LightInn/argonis/internal/notify"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

func TestIntrusionDue(t *testing.T) {
	at := func(day, hour, floor int) time.Time { return time.Date(2026, 12, day, hour, floor, 0, 0, time.Local) }
	cases := []struct {
		name      string
		now, last time.Time
		every     time.Duration
		hour      int
		want      bool
	}{
		{"jamais lancé", at(16, 14, 0), time.Time{}, 24 * time.Hour, 3, true},
		{"il y a 10 h", at(16, 14, 0), at(16, 4, 0), 24 * time.Hour, 3, false},
		{"il y a 25 h, avant l'heure creuse", at(16, 2, 0), at(15, 1, 0), 24 * time.Hour, 3, false},
		{"il y a 25 h, après l'heure creuse", at(16, 3, 30), at(15, 2, 30), 24 * time.Hour, 3, true},
		{"il y a 37 h : rattrapage même avant l'heure", at(16, 1, 0), at(14, 12, 0), 24 * time.Hour, 3, true},
		{"déjà lancé aujourd'hui", at(16, 20, 0), at(16, 3, 0), 24 * time.Hour, 3, false},
		{"la veille à minuit moins dix", at(16, 3, 5), at(15, 23, 50), 24 * time.Hour, 3, false},
		{"dérive de quelques secondes", at(16, 3, 0), at(15, 3, 0).Add(10 * time.Second), 24 * time.Hour, 3, true},
		{"désactivé", at(16, 14, 0), time.Time{}, 0, 3, false},
		{"toutes les 6 h, l'heure creuse ne compte pas", at(16, 14, 0), at(16, 8, 0), 6 * time.Hour, 3, true},
	}
	cases = append(cases, struct {
		name      string
		now, last time.Time
		every     time.Duration
		hour      int
		want      bool
	}{"heure 0 : se cale sur minuit", at(17, 0, 5), at(16, 0, 0).Add(10 * time.Second), 24 * time.Hour, 0, true})
	for _, c := range cases {
		if got := intrusionDue(c.now, c.last, c.every, c.hour); got != c.want {
			t.Errorf("%s : intrusionDue = %v, attendu %v", c.name, got, c.want)
		}
	}
}

// ---- fabrique de collecteur de test ----

type fakeIntrusionSource struct {
	mu      sync.Mutex
	targets []IntrusionTarget
	calls   atomic.Int32
}

func (*fakeIntrusionSource) Machines(context.Context, string, Inventorier) ([]Machine, []string, error) {
	return nil, nil, nil
}

func (f *fakeIntrusionSource) IntrusionTargets(context.Context, string) ([]IntrusionTarget, []string, error) {
	f.calls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.targets, nil, nil
}

func (f *fakeIntrusionSource) set(t ...IntrusionTarget) { f.mu.Lock(); f.targets = t; f.mu.Unlock() }

func healthyFS() map[string]string {
	return map[string]string{
		"/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
		"/etc/shadow": "root:!:1:::::\ndaemon:*:1:::::\n",
		"/etc/group":  "root:x:0:\n",
	}
}

func fsWith(extra map[string]string) map[string]string {
	m := healthyFS()
	for k, v := range extra {
		m[k] = v
	}
	return m
}

type alerts struct {
	mu     sync.Mutex
	bodies []string
}

func (a *alerts) all() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.bodies...)
}

func newIntrusionCollector(t *testing.T, src *fakeIntrusionSource) (*Collector, *store.Store, *alerts) {
	t.Helper()
	st := storetest.Open(t)
	got := &alerts{}
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.mu.Lock()
		got.bodies = append(got.bodies, string(b))
		got.mu.Unlock()
	}))
	t.Cleanup(srv.Close)
	hooks, err := notify.ParseHooks("discord:" + srv.URL + "/d")
	if err != nil {
		t.Fatal(err)
	}
	c := &Collector{
		Store: st, Node: "infra", Sources: []MachineSource{src},
		Notifier:       &notify.Notifier{Store: st, Sender: notify.NewSender("test"), Hooks: hooks, Link: "https://argonis.exemple.org"},
		IntrusionEvery: 24 * time.Hour, IntrusionHour: 3, IntrusionAlertMin: "haute",
		IntrusionPause: -1,
	}
	c.IntrusionRate.FilesPerSec, c.IntrusionRate.BytesPerSec = -1, -1 // pas de limite : les tests n'attendent pas
	return c, st, got
}

func lastRun(t *testing.T, st *store.Store, node string) store.IntrusionNode {
	t.Helper()
	nodes, err := st.IntrusionNodes(context.Background(), store.WholeFleet)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if n.Node == node {
			return n
		}
	}
	t.Fatalf("machine %s absente : %+v", node, nodes)
	return store.IntrusionNode{}
}

func TestIntrusionPassStoresRunAndSignals(t *testing.T) {
	src := &fakeIntrusionSource{}
	src.set(IntrusionTarget{Node: "infra.vm1", Reader: intrusion.NewMemReader(fsWith(map[string]string{
		"/etc/passwd": healthyFS()["/etc/passwd"] + "toor:x:0:0::/root:/bin/sh\n",
		"/etc/shadow": healthyFS()["/etc/shadow"] + "toor:!:1:::::\n",
	}))})
	c, st, al := newIntrusionCollector(t, src)
	c.runIntrusion(context.Background())

	sigs, _ := st.IntrusionSignals(context.Background(), store.WholeFleet, "infra.vm1", false)
	var uid0 bool
	for _, g := range sigs {
		uid0 = uid0 || (g.Key == "uid0:toor" && g.Severity == "critique")
	}
	if !uid0 { // toor (UID 0, avec un shell) déclenche aussi la règle du compte de service
		t.Fatalf("signaux = %+v", sigs)
	}
	n := lastRun(t, st, "infra.vm1")
	if n.LastRun == nil || !n.LastRun.OK || n.LastRun.Files == 0 || n.Validated || n.Pending == 0 {
		t.Fatalf("passage = %+v", n)
	}
	bodies := al.all()
	if len(bodies) != 1 || !strings.Contains(bodies[0], "ARGONIS [!] #INTRUSION - infra.vm1") || !strings.Contains(bodies[0], "[critique]") ||
		!strings.Contains(bodies[0], "https://argonis.exemple.org/intrusions") {
		t.Fatalf("alertes = %v", bodies)
	}
	c.runIntrusion(context.Background()) // même constat : pas de seconde alerte
	if len(al.all()) != 1 {
		t.Fatalf("%d alertes après le second passage", len(al.all()))
	}
}

type brokenReader struct{}

func (brokenReader) Stat(context.Context, string) (intrusion.FileInfo, error) {
	return intrusion.FileInfo{}, errors.New("API Incus hors service")
}

func (brokenReader) Read(context.Context, string, int64) ([]byte, error) {
	return nil, errors.New("API Incus hors service")
}

func (brokenReader) Tail(context.Context, string, int64) ([]byte, error) {
	return nil, errors.New("API Incus hors service")
}

func (brokenReader) List(context.Context, string) ([]string, error) {
	return nil, errors.New("API Incus hors service")
}

func TestIntrusionUnreachableTargetCreatesNothing(t *testing.T) {
	src := &fakeIntrusionSource{}
	src.set(IntrusionTarget{Node: "infra.vm1", Reader: intrusion.NewMemReader(fsWith(map[string]string{
		"/etc/passwd": healthyFS()["/etc/passwd"] + "toor:x:0:0::/root:/bin/sh\n", "/etc/shadow": healthyFS()["/etc/shadow"] + "toor:!:1:::::\n",
	}))})
	c, st, _ := newIntrusionCollector(t, src)
	c.runIntrusion(context.Background())
	before, _ := st.IntrusionSignals(context.Background(), store.WholeFleet, "infra.vm1", false)
	if len(before) == 0 {
		t.Fatal("un signal est attendu au premier passage")
	}
	src.set(IntrusionTarget{Node: "infra.vm1", Reader: brokenReader{}})
	c.runIntrusion(context.Background())

	n := lastRun(t, st, "infra.vm1")
	if n.LastRun.OK || n.LastRun.Message == "" || len(n.LastRun.Unreadable) == 0 {
		t.Fatalf("passage = %+v", n.LastRun)
	}
	sigs, _ := st.IntrusionSignals(context.Background(), store.WholeFleet, "infra.vm1", false)
	if len(sigs) != len(before) {
		t.Fatalf("un contrôle impossible ne ferme ni n'ouvre rien : %+v", sigs)
	}
}

func TestIntrusionAlertThreshold(t *testing.T) {
	src := &fakeIntrusionSource{}
	src.set(IntrusionTarget{Node: "infra.vm1", Reader: intrusion.NewMemReader(fsWith(map[string]string{
		"/etc/passwd": healthyFS()["/etc/passwd"] + "backdoor:x:998:998::/var/x:/bin/bash\n", "/etc/shadow": healthyFS()["/etc/shadow"] + "backdoor:!:1:::::\n",
		// Un shell ne vaut une règle que si quelque chose ouvre le compte : ici, une clé.
		"/var/x/.ssh/authorized_keys": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl x\n",
	}))})
	c, st, al := newIntrusionCollector(t, src)
	c.IntrusionAlertMin = "critique"
	c.IntrusionChecks = []intrusion.Check{intrusion.CheckAccounts} // la clé, vue aussi par les clés SSH, ferait un second signal
	c.runIntrusion(context.Background())
	if sigs, _ := st.IntrusionSignals(context.Background(), store.WholeFleet, "", false); len(sigs) != 1 || sigs[0].Severity != "haute" {
		t.Fatalf("signaux = %+v", sigs)
	}
	if len(al.all()) != 0 {
		t.Fatalf("alerte envoyée sous le seuil : %v", al.all())
	}
}

type countingReader struct {
	intrusion.Reader

	active, peak *atomic.Int32
}

func (r countingReader) Read(ctx context.Context, p string, limit int64) ([]byte, error) {
	n := r.active.Add(1)
	for {
		old := r.peak.Load()
		if n <= old || r.peak.CompareAndSwap(old, n) {
			break
		}
	}
	time.Sleep(time.Millisecond)
	defer r.active.Add(-1)
	return r.Reader.Read(ctx, p, limit)
}

func TestIntrusionOneTargetAtATime(t *testing.T) {
	var active, peak atomic.Int32
	mk := func(node string) IntrusionTarget {
		return IntrusionTarget{Node: node, Reader: countingReader{Reader: intrusion.NewMemReader(healthyFS()), active: &active, peak: &peak}}
	}
	src := &fakeIntrusionSource{}
	src.set(mk("infra.a"), mk("infra.b"))
	c, st, _ := newIntrusionCollector(t, src)
	c.runIntrusion(context.Background())
	if peak.Load() != 1 {
		t.Fatalf("lectures simultanées : %d", peak.Load())
	}
	lastRun(t, st, "infra.a")
	lastRun(t, st, "infra.b")
}

type gatedReader struct {
	intrusion.Reader

	gate chan struct{}
}

func (r gatedReader) Read(ctx context.Context, p string, limit int64) ([]byte, error) {
	select {
	case <-r.gate:
	case <-ctx.Done():
	}
	return r.Reader.Read(ctx, p, limit)
}

func TestIntrusionRunOncePerRequest(t *testing.T) {
	gate := make(chan struct{})
	src := &fakeIntrusionSource{}
	src.set(IntrusionTarget{Node: "infra.a", Reader: gatedReader{Reader: intrusion.NewMemReader(healthyFS()), gate: gate}})
	c, st, _ := newIntrusionCollector(t, src)
	ctx := context.Background()

	c.startIntrusion(ctx) // jamais lancé : c'est dû
	if !c.intrusionBusy.Load() {
		t.Fatal("un passage aurait dû démarrer")
	}
	_ = st.SetMeta(ctx, store.MetaIntrusionRequest, "1")
	c.startIntrusion(ctx) // un passage est en cours : ni second passage, ni demande perdue
	if v, _ := st.Meta(ctx, store.MetaIntrusionRequest); v != "1" {
		t.Fatalf("la demande doit être gardée pour après : %q", v)
	}
	close(gate)
	for i := 0; i < 500 && c.intrusionBusy.Load(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if c.intrusionBusy.Load() {
		t.Fatal("le passage ne se termine pas")
	}
	if n := src.calls.Load(); n != 1 {
		t.Fatalf("%d passages, attendu 1", n)
	}
	if last, _ := st.Meta(ctx, store.MetaIntrusionLast); last == "" {
		t.Fatal("l'heure du passage doit être gardée")
	}
}

type fakeIncusFiles struct{ fakeIncus }

func (fakeIncusFiles) StatFile(context.Context, incus.Instance, string) (incus.FileStat, error) {
	return incus.FileStat{Size: -1}, nil
}

func (fakeIncusFiles) ListDir(context.Context, incus.Instance, string) ([]string, error) {
	return nil, incus.ErrNotFound
}

func (fakeIncusFiles) ReadFileMax(context.Context, incus.Instance, string, int64) ([]byte, error) {
	return nil, incus.ErrNotFound
}

func (fakeIncusFiles) CopyFileMax(context.Context, incus.Instance, string, io.Writer, int64) (int64, error) {
	return 0, incus.ErrNotFound
}

func TestIncusSourceIntrusionTargets(t *testing.T) {
	down := true
	s := &IncusSource{API: fakeIncusFiles{fakeIncus{webDown: &down}}}
	targets, _, err := s.IntrusionTargets(context.Background(), "infra")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tg := range targets {
		names = append(names, tg.Node)
	}
	if strings.Join(names, ",") != "infra.web,infra.off,infra.k3s-1,infra.lab.db" { // les instances arrêtées restent des cibles : « impossible », pas « propre »
		t.Fatalf("cibles = %v", names)
	}
	// une API sans lecture de fichiers ne permet aucun contrôle : erreur claire
	if _, _, err := (&IncusSource{API: fakeIncus{}}).IntrusionTargets(context.Background(), "infra"); err == nil {
		t.Fatal("API sans lecture de fichiers : une erreur est attendue")
	}
}

func TestIntrusionLocalHostUsesHostRoot(t *testing.T) {
	root := t.TempDir()
	for p, body := range fsWith(map[string]string{
		"/etc/passwd": healthyFS()["/etc/passwd"] + "toor:x:0:0::/root:/usr/sbin/nologin\n",
		"/etc/shadow": healthyFS()["/etc/shadow"] + "toor:!:1:::::\n",
	}) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, p), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	c, st, _ := newIntrusionCollector(t, &fakeIntrusionSource{})
	c.IntrusionLocal, c.HostRoot = true, root // ARGONIS_HOST_ROOT : l'hôte monté dans le conteneur du collecteur
	c.runIntrusion(context.Background())
	sigs, _ := st.IntrusionSignals(context.Background(), store.WholeFleet, "infra", false)
	if len(sigs) != 1 || sigs[0].Key != "uid0:toor" {
		t.Fatalf("l'hôte local doit être lu sous ARGONIS_HOST_ROOT : %+v", sigs)
	}
}

// Le passage doit retomber sur l'heure creuse et y rester, quel que soit le premier lancement
// (démarrage en plein jour, « Contrôler maintenant », rattrapage après une panne).
func TestIntrusionDueDoesNotDrift(t *testing.T) {
	for _, hour := range []int{3, 0, 23} {
		for _, startHour := range []int{14, 1, 22} {
			last := time.Date(2026, 12, 1, startHour, 0, 0, 0, time.Local)
			now := last
			var landed []int
			for range 8 {
				for !intrusionDue(now, last, 24*time.Hour, hour) {
					now = now.Add(10 * time.Minute)
					if now.Sub(last) > 72*time.Hour {
						t.Fatalf("heure %d, départ %d h : jamais dû", hour, startHour)
					}
				}
				landed = append(landed, now.Hour())
				last = now
			}
			for _, h := range landed[2:] { // après la mise en place, toujours dans les 10 min de l'heure creuse
				if h != hour {
					t.Fatalf("heure %d, départ %d h : passages à %v h", hour, startHour, landed)
				}
			}
		}
	}
}

type hangReader struct{ intrusion.Reader }

func (hangReader) Read(ctx context.Context, _ string, _ int64) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestIntrusionBudgetBoundsASlowRead(t *testing.T) {
	src := &fakeIntrusionSource{}
	src.set(IntrusionTarget{Node: "infra.slow", Reader: hangReader{intrusion.NewMemReader(healthyFS())}})
	c, st, _ := newIntrusionCollector(t, src)
	c.IntrusionBudget = 150 * time.Millisecond
	done := make(chan struct{})
	go func() { c.runIntrusion(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("une lecture qui ne revient pas n'est pas bornée par le budget")
	}
	n := lastRun(t, st, "infra.slow")
	if n.LastRun.OK || !n.LastRun.Incomplete {
		t.Fatalf("passage = %+v", n.LastRun)
	}
}

func TestIntrusionPassKeepsItsSettingsWhenReloaded(t *testing.T) {
	gate := make(chan struct{})
	src := &fakeIntrusionSource{}
	src.set(IntrusionTarget{Node: "infra.a", Reader: gatedReader{Reader: intrusion.NewMemReader(fsWith(map[string]string{
		"/etc/passwd": healthyFS()["/etc/passwd"] + "toor:x:0:0::/root:/usr/sbin/nologin\n", "/etc/shadow": healthyFS()["/etc/shadow"] + "toor:!:1:::::\n",
	})), gate: gate}})
	c, _, al := newIntrusionCollector(t, src)
	c.startIntrusion(context.Background())
	// le rechargement des réglages (boucle principale) remplace les champs pendant le passage
	c.Notifier, c.Sources, c.IntrusionAlertMin = nil, nil, "critique"
	close(gate)
	for i := 0; i < 500 && c.intrusionBusy.Load(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if len(al.all()) != 1 {
		t.Fatalf("le passage doit garder les réglages de son départ : %d alertes", len(al.all()))
	}
}

func TestIntrusionStoppedInstanceIsRecordedNotClean(t *testing.T) {
	src := &fakeIntrusionSource{}
	src.set(IntrusionTarget{Node: "infra.web", Reader: stoppedReader{}})
	c, st, _ := newIntrusionCollector(t, src)
	c.runIntrusion(context.Background())
	n := lastRun(t, st, "infra.web")
	if n.LastRun.OK || len(n.LastRun.Unreadable) == 0 || !strings.Contains(n.LastRun.Message, "aucun contrôle") {
		t.Fatalf("passage = %+v", n.LastRun)
	}
}

// Une alerte par machine et par passage, pour ce qui vient de changer (règle ou écart) à
// partir du seuil : elle se lit seule (machine, changement, combien d'autres, que faire).
func TestIntrusionAlertOnePerMachine(t *testing.T) {
	cfg := intrusionConfig{notifier: &notify.Notifier{Link: "https://argonis.exemple.org"}, alertMin: "haute"}
	key := "Clé SSH autorisée pour root (SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA)"
	ev, ok := intrusionAlert(cfg, "infra.vm1", []store.IntrusionSignal{
		{Check: "cron", Key: "cron:/etc/cron.d/x", Change: "added", Severity: "moyenne", Title: "Nouveau : tâche"},
		{Check: "cles-ssh", Key: "key:root:SHA256:A", Path: "/root/.ssh/authorized_keys", Change: "added", Severity: "haute", Title: "Nouveau : " + key},
		{Check: "comptes", Key: "user:bob", Change: "added", Severity: "haute", Title: "Nouveau : Compte bob"},
		{Check: "cron", Key: "cron:/etc/cron.d/certbot", Change: "added", Severity: "basse", Title: "Nouveau : certbot"},
	}, "")
	want := "[haute] Nouveau : Clé SSH autorisée pour root (+1). Pas vous : retirez sa ligne de /root/.ssh/authorized_keys"
	if !ok || ev.Subject != "infra.vm1" || ev.Summary != want || ev.Link != "https://argonis.exemple.org/intrusions" || ev.Urgent {
		t.Fatalf("alerte = %+v", ev)
	}
	if !ev.Max {
		t.Fatal("une clé sur root ou un nouveau compte : priorité la plus haute (ntfy 5)")
	}
	if ev, _ := intrusionAlert(cfg, "infra.vm1", []store.IntrusionSignal{{Check: "cron", Key: "cron:/etc/cron.d/x", Change: "added", Severity: "haute", Title: "Nouveau : tâche"}}, ""); ev.Max {
		t.Fatal("une tâche planifiée seule n'est pas en priorité la plus haute")
	}
	if len([]rune(ev.Summary)) > alertSummaryMax || strings.Contains(ev.Body(), "…") {
		t.Fatalf("résumé coupé : %q", ev.Body())
	}
	ev, _ = intrusionAlert(cfg, "infra.vm1", []store.IntrusionSignal{
		{Check: "ports", Key: "tcp:0.0.0.0:4444", Change: "added", Severity: "haute", Title: "Nouveau : port 4444"},
		{Check: "comptes", Key: "uid0:toor", Change: "rule", Severity: "critique", Title: "Second compte UID 0 : toor"},
	}, "")
	if !strings.HasPrefix(ev.Summary, "[critique] Second compte UID 0 : toor (+1). Pas vous : ") || !ev.Urgent || !ev.Max {
		t.Fatalf("la règle d'abord : %+v", ev)
	}
	if _, ok := intrusionAlert(cfg, "infra.vm1", []store.IntrusionSignal{{Change: "added", Severity: "basse", Title: "Nouveau : certbot"}}, ""); ok {
		t.Fatal("alerte sous le seuil")
	}
	// Une instance : la commande se lance depuis l'hôte, dans l'instance, jamais sur l'hôte.
	ev, _ = intrusionAlert(cfg, "infra.vm1", []store.IntrusionSignal{{Check: "comptes", Key: "user:bob", Change: "added", Severity: "haute", Title: "Nouveau : Compte bob"}}, "incus exec vm1")
	if !strings.Contains(ev.Summary, "Pas vous : verrouillez-le sans le supprimer (incus exec vm1 -- sh -c 'usermod -L -e 1 bob')") {
		t.Fatalf("alerte d'une instance : %q", ev.Summary)
	}
}

// Mise en route sur plusieurs machines, puis premier tour après une mise à jour d'Argonis : un
// seul message pour le tour, jamais une rafale. Ensuite, une machine qui change : son alerte.
func TestIntrusionAlertsNeverBurst(t *testing.T) {
	src := &fakeIntrusionSource{}
	// toor a son propre dossier : la clé ajoutée à root plus bas ne l'ouvre pas (dans /root, elle
	// l'ouvrirait aussi, et ce serait elle le signal le plus grave).
	toor := fsWith(map[string]string{
		"/etc/passwd": healthyFS()["/etc/passwd"] + "toor:x:0:0::/var/toor:/bin/sh\n",
		"/etc/shadow": healthyFS()["/etc/shadow"] + "toor:!:1:::::\n",
	})
	readers := map[string]*intrusion.MemReader{}
	var targets []IntrusionTarget
	for _, n := range []string{"infra.vm1", "infra.vm2", "infra.vm3"} {
		readers[n] = intrusion.NewMemReader(fsWith(toor))
		targets = append(targets, IntrusionTarget{Node: n, Reader: readers[n]})
	}
	src.set(targets...)
	c, st, al := newIntrusionCollector(t, src)
	c.Version = "1.4.0"
	ctx := context.Background()
	c.runIntrusion(ctx)
	bodies := al.all()
	if len(bodies) != 1 || !strings.Contains(bodies[0], "3 machines") || !strings.Contains(bodies[0], "Contrôle mis en route : infra.vm1 [critique]") {
		t.Fatalf("mise en route : %v", bodies)
	}
	for n := range readers {
		pend, _ := st.PendingBaseline(ctx, n)
		if err := st.ValidateIntrusionBaseline(ctx, n, store.PendingDigest(pend), time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	c.runIntrusion(ctx)
	if len(al.all()) != 1 {
		t.Fatalf("rien n'a changé : %v", al.all()[1:])
	}

	// Mise à jour d'Argonis, et chaque machine bouge à la fois : un seul message.
	c.Version = "1.5.0"
	for _, r := range readers {
		r.Files["/etc/cron.d/nouveau"] = "* * * * * root /tmp/x\n"
		r.Files["/etc/passwd"] += "eve:x:1001:1001::/home/eve:/bin/bash\n"
	}
	c.runIntrusion(ctx)
	bodies = al.all()[1:]
	if len(bodies) != 1 || !strings.Contains(bodies[0], "Après la mise à jour d&#39;Argonis") && !strings.Contains(bodies[0], "Après la mise à jour d'Argonis") {
		t.Fatalf("après la mise à jour : %v", bodies)
	}

	// Ensuite, une machine change : son alerte, seule, lisible.
	readers["infra.vm2"].Files["/root/.ssh/authorized_keys"] = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl intrus\n"
	c.runIntrusion(ctx)
	bodies = al.all()[2:]
	if len(bodies) != 1 || !strings.Contains(bodies[0], "#INTRUSION - infra.vm2") || !strings.Contains(bodies[0], "Pas vous : retirez sa ligne de /root/.ssh/authorized_keys") ||
		strings.Contains(bodies[0], "SHA256") {
		t.Fatalf("une machine qui change : %v", bodies)
	}

	// Un écart sans gravité (eve rejoint un groupe sans droit d'administration) reste au
	// dashboard, sans message ; eve dans sudo, c'est une alerte.
	readers["infra.vm3"].Files["/etc/group"] += "video:x:44:eve\n"
	c.runIntrusion(ctx)
	if got := al.all()[3:]; len(got) != 0 {
		t.Fatalf("alerte pour un groupe sans droit : %v", got)
	}
	readers["infra.vm3"].Files["/etc/group"] += "sudo:x:27:eve\n"
	c.runIntrusion(ctx)
	if got := al.all()[3:]; len(got) != 1 || !strings.Contains(got[0], "#INTRUSION - infra.vm3") || !strings.Contains(got[0], "Groupe sudo") ||
		!strings.Contains(got[0], "gpasswd -d") {
		t.Fatalf("eve dans sudo : %v", got)
	}
}

// Premier passage sur une Debian sous journald seul : la référence est classée (comptes
// système attendus, root à regarder) et les connexions SSH sont « indisponibles ici », pas
// « impossibles ». Une fois la référence validée, la base de paquets n'est plus lue.
func TestIntrusionFirstPassClassifiesAndSSHUnavailable(t *testing.T) {
	src := &fakeIntrusionSource{}
	r := intrusion.NewMemReader(fsWith(map[string]string{
		"/var/lib/dpkg/status": "Package: cron-daemon-common\nStatus: install ok installed\n",
		"/proc/net/tcp":        "  sl  local_address rem_address   st\n",
		"/etc/crontab":         "# vide\n",
	}))
	src.set(IntrusionTarget{Node: "infra.vm1", Reader: r})
	c, st, _ := newIntrusionCollector(t, src)
	ctx := context.Background()
	c.runIntrusion(ctx)

	n := lastRun(t, st, "infra.vm1")
	if n.LastRun == nil || !n.LastRun.OK || len(n.LastRun.Unreadable) != 0 || n.LastRun.Unavailable["connexions-ssh"] == "" {
		t.Fatalf("passage = %+v", n.LastRun)
	}
	pend, _ := st.PendingBaseline(ctx, "infra.vm1")
	review, expected := store.SplitPending(pend)
	if len(review) == 0 || review[0].Key != "user:root" || len(expected) == 0 {
		t.Fatalf("à regarder %+v, attendus %+v", review, expected)
	}
	if !slices.Contains(r.Reads, "/var/lib/dpkg/status") {
		t.Fatalf("référence à relire : la base de paquets doit être lue (%v)", r.Reads)
	}
	if err := st.ValidateIntrusionBaseline(ctx, "infra.vm1", store.PendingDigest(pend), time.Now()); err != nil {
		t.Fatal(err)
	}
	r.Reads = nil
	c.runIntrusion(ctx)
	for _, p := range r.Reads {
		if strings.HasPrefix(p, "/var/lib/dpkg") {
			t.Fatalf("référence validée : base de paquets lue (%s)", p)
		}
	}
}

// Une instance Debian 12 sans auth.log : le journal d'un conteneur se lit depuis l'hôte ; pour
// une machine virtuelle ou un stockage invisible d'ici, le contrôle des connexions SSH est
// impossible, avec un motif d'une ligne qui dit pourquoi.
func TestIncusJournalReasons(t *testing.T) {
	files := intrusion.NewMemReader(map[string]string{"/var/log/journal/0123/system.journal": "j"})
	api := memIncusFiles{files}
	for _, c := range []struct {
		in   incus.Instance
		want string
	}{
		{incus.Instance{Name: "ct", Type: "container", Pool: "lvm"}, "journal du conteneur hors d'atteinte depuis l'hôte"},
	} {
		rd := IncusReader{API: api, In: c.in, Storage: t.TempDir()}
		res := intrusion.Run(context.Background(), []intrusion.Check{intrusion.CheckSSHLogins}, intrusion.NewEnv(rd, nil, nil), 0)
		why := res.Unreadable["connexions-ssh"]
		if !strings.Contains(why, c.want) || strings.Contains(why, "\n") || strings.Contains(why, "contrôle impossible") || len(res.Unavailable) != 0 {
			t.Errorf("%s : motif %q (%+v)", c.in.Name, why, res)
		}
	}
}

// Le conteneur est lu par son système de fichiers sur l'hôte, sans lien suivi : un lien vers
// le journal de l'hôte est refusé et le contrôle reste impossible.
func TestIncusJournalRefusesLinkToHost(t *testing.T) {
	storage := t.TempDir()
	rootfs := filepath.Join(storage, "default/containers/ct/rootfs")
	if err := os.MkdirAll(filepath.Join(rootfs, "var/log"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/var/log/journal", filepath.Join(rootfs, "var/log/journal")); err != nil {
		t.Fatal(err)
	}
	rd := IncusReader{
		API: memIncusFiles{intrusion.NewMemReader(map[string]string{"/var/log/journal/x/system.journal": "j"})},
		In:  incus.Instance{Name: "ct", Type: "container", Pool: "default"}, Storage: storage,
	}
	_, err := rd.Journal(context.Background(), intrusion.JournalQuery{Units: []string{"ssh.service"}, Entries: 10}, 1<<20)
	if !errors.Is(err, intrusion.ErrUnsupported) || !strings.Contains(err.Error(), "lien") {
		t.Fatalf("lien vers l'hôte : %v", err)
	}
}

// memIncusFiles sert les fichiers d'une instance depuis un MemReader.
type memIncusFiles struct{ m *intrusion.MemReader }

func (f memIncusFiles) StatFile(ctx context.Context, _ incus.Instance, p string) (incus.FileStat, error) {
	st, err := f.m.Stat(ctx, p)
	if err != nil {
		return incus.FileStat{}, incus.ErrNotFound
	}
	typ := "file"
	if st.IsDir {
		typ = "directory"
	}
	return incus.FileStat{Size: st.Size, ModTime: st.ModTime, Type: typ}, nil
}

func (f memIncusFiles) ListDir(ctx context.Context, _ incus.Instance, p string) ([]string, error) {
	l, err := f.m.List(ctx, p)
	if err != nil {
		return nil, incus.ErrNotFound
	}
	return l, nil
}

func (f memIncusFiles) ReadFileMax(ctx context.Context, _ incus.Instance, p string, limit int64) ([]byte, error) {
	b, err := f.m.Read(ctx, p, limit)
	switch {
	case errors.Is(err, intrusion.ErrTooLarge):
		return nil, incus.ErrTooLarge
	case err != nil:
		return nil, incus.ErrNotFound
	}
	return b, nil
}

func (f memIncusFiles) CopyFileMax(ctx context.Context, in incus.Instance, p string, w io.Writer, limit int64) (int64, error) {
	b, err := f.ReadFileMax(ctx, in, p, limit)
	if err != nil {
		return 0, err
	}
	n, err := w.Write(b)
	return int64(n), err
}

// Non-régression (relecture 3) : sur une Ubuntu 24.04 validée, un sudoers forgé à la manière de
// cloud-init pour un compte neuf envoie une alerte, lisible seule.
func TestIntrusionForgedSudoersAlerts(t *testing.T) {
	m := intrusiontest.Ubuntu2404()
	src := &fakeIntrusionSource{}
	src.set(IntrusionTarget{Node: "infra.web", Reader: m})
	c, st, al := newIntrusionCollector(t, src)
	ctx := context.Background()
	c.runIntrusion(ctx)
	pend, _ := st.PendingBaseline(ctx, "infra.web")
	if err := st.ValidateIntrusionBaseline(ctx, "infra.web", store.PendingDigest(pend), time.Now()); err != nil {
		t.Fatal(err)
	}
	before := len(al.all())
	m.Files["/etc/sudoers.d/90-cloud-init-eve"] = "# Created by cloud-init v. 24.4 on Tue, 15 Dec 2026 10:00:00 +0000\n\n# User rules for eve\neve ALL=(ALL) NOPASSWD:ALL\n"
	c.runIntrusion(ctx)
	got := al.all()[before:]
	if len(got) != 1 || !strings.Contains(got[0], "#INTRUSION - infra.web") || !strings.Contains(got[0], "[haute] Nouveau : Fichier sudoers : /etc/sudoers.d/90-cloud-init-eve") ||
		!strings.Contains(got[0], "visudo") {
		t.Fatalf("alertes : %v", got)
	}
}

// Non-régression (contre-relecture) : un nœud k3s validé par une version qui ne suivait pas les
// fichiers d'environnement des unités ; après la mise à jour, k3s.service.env va dans la liste
// à relire, sans signal ni alerte.
func TestIntrusionWidenedScopeNoAlert(t *testing.T) {
	src := &fakeIntrusionSource{}
	src.set(IntrusionTarget{Node: "infra.k3s", Reader: intrusiontest.K3sNode()})
	c, st, al := newIntrusionCollector(t, src)
	ctx := context.Background()
	c.Version, c.IntrusionChecks = "0.13.0", intrusiontest.ChecksBeforeUnitEnv()
	c.runIntrusion(ctx)
	pend, _ := st.PendingBaseline(ctx, "infra.k3s")
	if err := st.ValidateIntrusionBaseline(ctx, "infra.k3s", store.PendingDigest(pend), time.Now()); err != nil {
		t.Fatal(err)
	}
	before := len(al.all())
	c.Version, c.IntrusionChecks = "0.14.0", nil // mise à jour : les contrôles de cette version
	c.runIntrusion(ctx)
	if got := al.all()[before:]; len(got) != 0 {
		t.Fatalf("alerte à la mise à jour : %v", got)
	}
	if sigs, _ := st.IntrusionSignals(ctx, store.WholeFleet, "infra.k3s", false); len(sigs) != 0 {
		t.Fatalf("signaux : %+v", sigs)
	}
	if pend, _ := st.PendingBaseline(ctx, "infra.k3s"); len(pend) != 1 || pend[0].Key != "unit:k3s.service.env" {
		t.Fatalf("à relire : %+v", pend)
	}
}

// bigIncusFiles annonce des tailles de fichier sans les fabriquer.
type bigIncusFiles struct {
	memIncusFiles

	sizes map[string]int64
}

func (f bigIncusFiles) StatFile(ctx context.Context, in incus.Instance, p string) (incus.FileStat, error) {
	st, err := f.memIncusFiles.StatFile(ctx, in, p)
	if n, ok := f.sizes[p]; ok {
		st.Size = n
	}
	return st, err
}

// stubJournal remplace journalctl : il rend le nom et le contenu des fichiers qu'on lui passe.
func stubJournal(t *testing.T) *[]string {
	t.Helper()
	var got []string
	old := journalFiles
	journalFiles = func(_ context.Context, files []*os.File, _ intrusion.JournalQuery, _ int64) ([]byte, error) {
		for _, f := range files {
			b, err := io.ReadAll(f)
			if err != nil {
				return nil, err
			}
			got = append(got, string(b))
		}
		return []byte(`{"MESSAGE":"Accepted publickey for debian from 203.0.113.10 port 51234 ssh2"}` + "\n"), nil
	}
	t.Cleanup(func() { journalFiles = old })
	return &got
}

// Une machine virtuelle Incus (un nœud k3s, souvent) : son journal est lu par l'API de
// fichiers de son agent, puis par le journalctl de l'hôte. Seuls les fichiers du journal
// système, les plus récents d'abord, au plus quatre, dans le budget d'octets.
func TestIncusVMJournalByAgent(t *testing.T) {
	got := stubJournal(t)
	t0 := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	dir := "/var/log/journal/0123456789abcdef0123456789abcdef/"
	m := intrusion.NewMemReader(map[string]string{
		dir + "system.journal":        "actif",
		dir + "user-1000.journal":     "utilisateur",
		dir + "system@0000-a.journal": "archive a",
		dir + "system@0000-b.journal": "archive b",
		dir + "system@0000-c.journal": "archive c",
		dir + "system@0000-d.journal": "archive d",
		dir + "notes.txt":             "autre",
	})
	m.Mods = map[string]time.Time{dir + "system.journal": t0.Add(10 * time.Hour), dir + "user-1000.journal": t0.Add(20 * time.Hour)}
	for i, n := range []string{"a", "b", "c", "d"} {
		m.Mods[dir+"system@0000-"+n+".journal"] = t0.Add(time.Duration(i) * time.Hour)
	}
	rd := IncusReader{API: memIncusFiles{m}, In: incus.Instance{Name: "k3s-1", Type: "virtual-machine"}}
	res := intrusion.Run(context.Background(), []intrusion.Check{intrusion.CheckSSHLogins}, intrusion.NewEnv(rd, nil, nil), 0)
	if len(res.Unreadable) != 0 || len(res.Unavailable) != 0 || len(res.Observations) != 1 || res.Observations[0].Key != "ssh:debian@203.0.113.10" {
		t.Fatalf("passage : %+v", res)
	}
	if strings.Join(*got, ",") != "actif,archive d,archive c,archive b" {
		t.Fatalf("fichiers lus : %v", *got)
	}
	ents, _ := os.ReadDir(os.TempDir())
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "argonis-journal-") {
			t.Errorf("copie du journal laissée sur l'hôte : %s", e.Name())
		}
	}
}

// Un journal actif trop gros pour l'agent : le contrôle est impossible, et le motif dit le
// réglage qui le rend possible. Sans /var/log/journal, le journal volatil de /run est lu.
func TestIncusVMJournalBounds(t *testing.T) {
	got := stubJournal(t)
	active := "/var/log/journal/0123/system.journal"
	m := intrusion.NewMemReader(map[string]string{active: "énorme"})
	rd := IncusReader{API: bigIncusFiles{memIncusFiles{m}, map[string]int64{active: 300 << 20}}, In: incus.Instance{Name: "k3s-1", Type: "virtual-machine"}}
	res := intrusion.Run(context.Background(), []intrusion.Check{intrusion.CheckSSHLogins}, intrusion.NewEnv(rd, nil, nil), 0)
	why := res.Unreadable["connexions-ssh"]
	if !strings.Contains(why, "journal de la VM trop gros pour son agent (300 Mo, au plus 128 Mo) : réglez-y SystemMaxFileSize=128M (journald.conf)") ||
		strings.Contains(why, "…") || strings.Contains(why, "\n") || len(*got) != 0 {
		t.Fatalf("motif : %q (lus : %v)", why, *got)
	}

	vol := intrusion.NewMemReader(map[string]string{"/run/log/journal/0123/system.journal": "volatil"})
	rd = IncusReader{API: memIncusFiles{vol}, In: incus.Instance{Name: "k3s-2", Type: "virtual-machine"}}
	res = intrusion.Run(context.Background(), []intrusion.Check{intrusion.CheckSSHLogins}, intrusion.NewEnv(rd, nil, nil), 0)
	if len(res.Unreadable) != 0 || strings.Join(*got, ",") != "volatil" {
		t.Fatalf("journal volatil : %+v (lus : %v)", res, *got)
	}
}

// Relecture : un collecteur tué pendant une copie laisse son dossier (jusqu'à 128 Mo) à côté de
// la base. La lecture suivante l'efface ; une copie récente (en cours ailleurs) et les autres
// fichiers du dossier restent.
func TestIncusVMJournalSweepsLeftovers(t *testing.T) {
	stubJournal(t)
	spool := t.TempDir()
	old := time.Now().Add(-2 * time.Hour)
	for _, d := range []string{"argonis-journal-111", "argonis-journal-222", "autre"} {
		if err := os.MkdirAll(filepath.Join(spool, d), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(spool, d, "x.journal"), []byte("reste"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"argonis-journal-111", "autre"} {
		if err := os.Chtimes(filepath.Join(spool, d), old, old); err != nil {
			t.Fatal(err)
		}
	}
	m := intrusion.NewMemReader(map[string]string{"/var/log/journal/0123/system.journal": "actif"})
	rd := IncusReader{API: memIncusFiles{m}, In: incus.Instance{Name: "k3s-1", Type: "virtual-machine"}, Spool: spool}
	if _, err := rd.Journal(context.Background(), intrusion.JournalQuery{Units: []string{"ssh.service"}, Entries: 10}, 1<<20); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(spool)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "argonis-journal-222,autre" {
		t.Fatalf("après la lecture : %v", names)
	}
}

// Après une mise à jour d'Argonis, le contrôle n'attend pas l'heure creuse du lendemain : un
// contrôle qui était impossible (le journal de systemd que l'ancienne version ne lisait pas)
// se refait peu après le démarrage. Une fois par démarrage : s'il ne s'achève pas, ou si le
// contrôle reste impossible, il ne tourne pas en boucle.
func TestIntrusionRedoneAfterUpdate(t *testing.T) {
	src := &fakeIntrusionSource{}
	src.set(IntrusionTarget{Node: "infra.a", Reader: intrusion.NewMemReader(healthyFS())})
	c, st, _ := newIntrusionCollector(t, src)
	ctx := context.Background()
	wait := func() {
		t.Helper()
		for i := 0; i < 500 && c.intrusionBusy.Load(); i++ {
			time.Sleep(10 * time.Millisecond)
		}
	}
	recent := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339) // dernier passage : pas dû avant demain
	_ = st.SetMeta(ctx, store.MetaIntrusionLast, recent)
	_ = st.SetMeta(ctx, store.MetaIntrusionVersion, "v0.20.0")

	c.Version = "v0.20.0" // même version : on attend l'heure creuse
	c.startIntrusion(ctx)
	wait()
	if n := src.calls.Load(); n != 0 {
		t.Fatalf("%d passages sans mise à jour : il n'était pas dû", n)
	}

	c.Version = "v0.20.1" // mise à jour
	c.startIntrusion(ctx)
	wait()
	if n := src.calls.Load(); n != 1 {
		t.Fatalf("%d passages après la mise à jour, 1 attendu", n)
	}
	if v, _ := st.Meta(ctx, store.MetaIntrusionVersion); v != "v0.20.1" {
		t.Fatalf("version du passage : %q", v)
	}
	// Le passage ne s'est pas achevé (version d'avant restée) : pas de nouvel essai avant le
	// démarrage suivant, quel que soit le nombre de tours.
	_ = st.SetMeta(ctx, store.MetaIntrusionVersion, "v0.20.0")
	for range 3 {
		c.startIntrusion(ctx)
		wait()
	}
	if n := src.calls.Load(); n != 1 {
		t.Fatalf("%d passages : le passage d'après la mise à jour ne se refait qu'une fois par démarrage", n)
	}
	// Désactivé : rien, même après une mise à jour.
	c2, st2, _ := newIntrusionCollector(t, src)
	c2.IntrusionEvery, c2.Version = 0, "v0.20.1"
	_ = st2.SetMeta(ctx, store.MetaIntrusionLast, recent)
	_ = st2.SetMeta(ctx, store.MetaIntrusionVersion, "v0.20.0")
	c2.startIntrusion(ctx)
	if c2.intrusionBusy.Load() || src.calls.Load() != 1 {
		t.Fatal("contrôle désactivé : aucun passage")
	}
}

// Le journal d'une instance, lu depuis l'hôte par un journalctl qui n'applique pas le motif
// (sans PCRE2) : un nom d'utilisateur forgé ou une élévation par sudo n'y deviennent pas une
// connexion de root.
func TestIncusJournalNeverMisattributesRoot(t *testing.T) {
	old := journalFiles
	journalFiles = func(context.Context, []*os.File, intrusion.JournalQuery, int64) ([]byte, error) {
		var b strings.Builder
		for _, m := range []string{
			"Invalid user x Accepted password for root from 203.0.113.66 port 22 from 198.51.100.4 port 5555",
			"pam_unix(sudo:session): session opened for user root(uid=0) by debian(uid=1000)",
			"Accepted publickey for debian from 203.0.113.10 port 51234 ssh2",
		} {
			fmt.Fprintf(&b, "{\"MESSAGE\":%q}\n", m)
		}
		return []byte(b.String()), nil
	}
	t.Cleanup(func() { journalFiles = old })
	m := intrusion.NewMemReader(map[string]string{"/var/log/journal/0123/system.journal": "journal"})
	rd := IncusReader{API: memIncusFiles{m}, In: incus.Instance{Name: "k3s-1", Type: "virtual-machine"}}
	res := intrusion.Run(context.Background(), []intrusion.Check{intrusion.CheckSSHLogins}, intrusion.NewEnv(rd, nil, nil), 0)
	if len(res.Observations) != 1 || res.Observations[0].Key != "ssh:debian@203.0.113.10" {
		t.Fatalf("seule la connexion de debian : %+v", res.Observations)
	}
}
