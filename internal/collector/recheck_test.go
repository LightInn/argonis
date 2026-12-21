package collector

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/docker"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// « Revérifier » un geste : le collecteur ne relit que la cible du geste. Le blog, redéployé
// sur une image corrigée, est relu ; le proxy, dont l'image a aussi changé, et l'hôte ne le sont
// pas, et restent tels quels. La revérification est close, le geste a disparu.
func TestRecheckReadsOnlyTheTargets(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	dk := &fakeDocker{containers: []docker.Container{
		{Name: "app123-104512345678", Image: "ghcr.io/lightinn/blog:latest", ImageID: "sha256:blog", State: "running"},
		{Name: "coolify-proxy", Image: "traefik:v3", ImageID: "sha256:traefik", State: "running"},
	}}
	var hostScans int
	var scanned []string
	c := &Collector{Store: st, Coolify: fakeCoolify{}, OSV: &fakeOSV{t: t, mod: time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)}, Node: "srv", Version: "test", Interval: time.Hour}
	c.Inventorier = Inventorier{
		Runtime: dk, HostRoot: "/", HostName: "srv", TmpDir: t.TempDir(),
		ScanHost: func(context.Context, string) ([]inventory.Package, error) {
			hostScans++
			return nil, nil
		},
		ScanImage: func(_ context.Context, tar string) ([]inventory.Package, error) {
			b, _ := os.ReadFile(tar)
			scanned = append(scanned, string(b))
			switch string(b) {
			case "sha256:blog":
				return []inventory.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.15", Location: "app/package-lock.json"}}, nil
			case "sha256:blog2": // lodash retiré (le faux OSV ne regarde pas les versions)
				return []inventory.Package{{Ecosystem: "npm", Name: "left-pad", Version: "1.3.0", Location: "app/package-lock.json"}}, nil
			}
			return nil, nil
		},
	}
	if err := c.Run(ctx, KindFull); err != nil {
		t.Fatal(err)
	}
	plan, err := st.Actions(ctx, "", "srv/container:app123")
	if err != nil || len(plan.Actions) != 1 {
		t.Fatalf("geste du blog : %+v, %v", plan.Actions, err)
	}
	actionID := plan.Actions[0].ID
	if _, err := st.RequestRecheck(ctx, actionID); err != nil {
		t.Fatal(err)
	}

	// Le blog est redéployé sur une image corrigée ; l'image du proxy change aussi.
	dk.containers[0].Name, dk.containers[0].ImageID = "app123-209999999999", "sha256:blog2"
	dk.containers[1].ImageID = "sha256:traefik2"
	hostScans, scanned = 0, nil

	kind, targets, requested := c.nextScan(ctx, 24*time.Hour, 24*time.Hour)
	if kind != KindTarget || !requested || !slices.Equal(targets, []string{"srv/container:app123"}) {
		t.Fatalf("analyse suivante : %q %v %v", kind, targets, requested)
	}
	if err := c.pass(ctx, kind, targets); err != nil {
		t.Fatal(err)
	}
	if hostScans != 0 || !slices.Equal(scanned, []string{"sha256:blog2"}) {
		t.Fatalf("relu : hôte %d fois, images %v ; attendu la seule nouvelle image du blog", hostScans, scanned)
	}
	proxy, err := st.TargetSummary(ctx, "srv/container:coolify-proxy")
	if err != nil || proxy.Source != "image:srv:sha256:traefik" {
		t.Fatalf("le proxy, hors du geste, doit rester tel quel : %+v %v", proxy, err)
	}
	ov, _ := st.Overview(ctx)
	if len(ov.Targets) != 3 {
		t.Fatalf("cibles : %+v", ov.Targets)
	}
	m, err := st.Rechecks(ctx, store.WholeFleet)
	if err != nil || !m[actionID].Done() || len(m[actionID].Unread) != 0 {
		t.Fatalf("revérification : %+v %v", m[actionID], err)
	}
	if plan, _ := st.Actions(ctx, "", ""); slices.ContainsFunc(plan.Actions, func(a store.Action) bool { return a.ID == actionID }) {
		t.Fatalf("le geste corrigé est encore dans le plan : %+v", plan.Actions)
	}
	if scans, _ := st.Scans(ctx, store.WholeFleet, 1); scans[0].Kind != KindTarget || scans[0].Status != "ok" {
		t.Fatalf("historique : %+v", scans)
	}
}

// Le conteneur du geste n'est plus là quand le collecteur le relit (QA v0.15.0) : la
// revérification le dit, et ne conclut pas « corrigé » alors que le geste a quitté le plan.
func TestRecheckTargetGone(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	dk := &fakeDocker{containers: []docker.Container{
		{Name: "app123-104512345678", Image: "ghcr.io/lightinn/blog:latest", ImageID: "sha256:blog", State: "running"},
	}}
	c := &Collector{Store: st, Coolify: fakeCoolify{}, OSV: &fakeOSV{t: t, mod: time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)}, Node: "srv", Version: "test", Interval: time.Hour}
	c.Inventorier = Inventorier{
		Runtime: dk, HostRoot: "/", HostName: "srv", TmpDir: t.TempDir(),
		ScanHost: func(context.Context, string) ([]inventory.Package, error) { return nil, nil },
		ScanImage: func(context.Context, string) ([]inventory.Package, error) {
			return []inventory.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.15", Location: "app/package-lock.json"}}, nil
		},
	}
	if err := c.Run(ctx, KindFull); err != nil {
		t.Fatal(err)
	}
	plan, err := st.Actions(ctx, "", "srv/container:app123")
	if err != nil || len(plan.Actions) != 1 {
		t.Fatalf("geste du blog : %+v, %v", plan.Actions, err)
	}
	actionID := plan.Actions[0].ID
	if _, err := st.RequestRecheck(ctx, actionID); err != nil {
		t.Fatal(err)
	}
	dk.containers = nil
	kind, targets, _ := c.nextScan(ctx, 24*time.Hour, 24*time.Hour)
	if err := c.pass(ctx, kind, targets); err != nil {
		t.Fatal(err)
	}
	m, err := st.Rechecks(ctx, store.WholeFleet)
	if err != nil {
		t.Fatal(err)
	}
	r := m[actionID]
	if !r.Done() || len(r.Read()) != 0 || len(r.UnreadReasons()) != 1 || !strings.Contains(r.UnreadReasons()[0], "n'est plus en marche sur srv") {
		t.Fatalf("revérification : %+v", r)
	}
}

// Une analyse complète due ne prend pas les revérifications : elle ne dit pas quelles cibles
// elle n'a pas relues. La revérification reste demandée, puis le tour suivant la fait.
func TestRecheckNotTakenByFullScan(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	dk := &fakeDocker{containers: []docker.Container{
		{Name: "app123-104512345678", Image: "ghcr.io/lightinn/blog:latest", ImageID: "sha256:blog", State: "running"},
	}}
	c := &Collector{Store: st, Coolify: fakeCoolify{}, OSV: &fakeOSV{t: t, mod: time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)}, Node: "srv", Version: "test", Interval: time.Hour}
	c.Inventorier = Inventorier{
		Runtime: dk, HostRoot: "/", HostName: "srv", TmpDir: t.TempDir(),
		ScanHost: func(context.Context, string) ([]inventory.Package, error) { return nil, nil },
		ScanImage: func(context.Context, string) ([]inventory.Package, error) {
			return []inventory.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.15", Location: "app/package-lock.json"}}, nil
		},
	}
	if err := c.Run(ctx, KindFull); err != nil {
		t.Fatal(err)
	}
	plan, err := st.Actions(ctx, "", "srv/container:app123")
	if err != nil || len(plan.Actions) != 1 {
		t.Fatalf("geste du blog : %+v, %v", plan.Actions, err)
	}
	actionID := plan.Actions[0].ID
	if _, err := st.RequestRecheck(ctx, actionID); err != nil {
		t.Fatal(err)
	}
	// L'analyse complète est due (intervalle nul) : elle passe sans prendre la revérification.
	kind, targets, _ := c.nextScan(ctx, 0, 24*time.Hour)
	if kind != KindFull || len(targets) != 0 {
		t.Fatalf("analyse due : %q %v", kind, targets)
	}
	if err := c.pass(ctx, kind, targets); err != nil {
		t.Fatal(err)
	}
	if m, _ := st.Rechecks(ctx, store.WholeFleet); m[actionID].Done() {
		t.Fatalf("revérification close par une analyse complète : %+v", m[actionID])
	}
	kind, targets, _ = c.nextScan(ctx, 24*time.Hour, 24*time.Hour)
	if kind != KindTarget || !slices.Equal(targets, []string{"srv/container:app123"}) {
		t.Fatalf("tour suivant : %q %v", kind, targets)
	}
}

// notRead : pourquoi une cible visée n'a pas été relue par l'inventaire partiel.
func TestNotRead(t *testing.T) {
	host := store.TargetPlace{ID: "srv/host", Node: "srv", Kind: store.KindHost, Name: "srv"}
	app := store.TargetPlace{ID: "srv/container:app", Node: "srv", Kind: store.KindContainer, Name: "app"}
	ok := report.Report{DockerOK: true, Containers: []report.Container{{Name: "app", ImageID: "sha256:a"}}, Images: map[string]report.Inventory{}}
	cases := []struct {
		name string
		p    store.TargetPlace
		r    report.Report
		want string
	}{
		{"hôte relu", host, ok, ""},
		{"hôte illisible", host, report.Report{Host: report.Inventory{Error: "dpkg illisible"}}, "srv : hôte illisible (dpkg illisible)"},
		{"hôte non lu", host, report.Report{NoHost: true}, "srv : hôte non lu (lecture de l'hôte désactivée sur cette machine)"},
		{"conteneur relu", app, ok, ""},
		{"liste indisponible", app, report.Report{}, "app : liste des conteneurs indisponible sur srv"},
		{"conteneur parti", app, report.Report{DockerOK: true}, "app n'est plus en marche sur srv"},
		{"image illisible", app, report.Report{DockerOK: true, Containers: ok.Containers, Images: map[string]report.Inventory{"sha256:a": {Error: "export impossible"}}}, "app : image illisible (export impossible)"},
	}
	for _, tc := range cases {
		if got := notRead("srv", tc.p, &tc.r); got != tc.want {
			t.Errorf("%s : %q, attendu %q", tc.name, got, tc.want)
		}
	}
}

type oneMachine struct {
	m     Machine
	lists int
}

func (s *oneMachine) Machines(context.Context, string, Inventorier) ([]Machine, []string, error) {
	s.lists++
	return []Machine{s.m}, nil, nil
}

// Une cible d'une machine d'une source (instance Incus…) se relit par cette source ; l'hôte
// n'est pas relu, et la source n'est pas listée quand seul l'hôte est visé.
func TestRecheckSourceMachine(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	var hostScans, vmScans int
	scan := func(n *int) func(context.Context, string) ([]inventory.Package, error) {
		return func(context.Context, string) ([]inventory.Package, error) {
			*n++
			return nil, nil
		}
	}
	src := &oneMachine{m: Machine{Name: "srv.vm1", Inventorier: Inventorier{HostName: "vm1", TmpDir: t.TempDir(), ScanHost: scan(&vmScans)}}}
	c := &Collector{Store: st, OSV: &fakeOSV{t: t}, Node: "srv", Version: "test", Sources: []MachineSource{src}}
	c.Inventorier = Inventorier{HostName: "srv", TmpDir: t.TempDir(), ScanHost: scan(&hostScans)}
	if err := c.Run(ctx, KindFull); err != nil {
		t.Fatal(err)
	}
	hostScans, vmScans, src.lists = 0, 0, 0
	if err := c.RunTargets(ctx, []string{"srv.vm1/host"}); err != nil {
		t.Fatal(err)
	}
	if hostScans != 0 || vmScans != 1 || src.lists != 1 {
		t.Fatalf("hôte relu %d fois, instance %d, source listée %d", hostScans, vmScans, src.lists)
	}
	if err := c.RunTargets(ctx, []string{"srv/host"}); err != nil {
		t.Fatal(err)
	}
	if hostScans != 1 || vmScans != 1 || src.lists != 1 {
		t.Fatalf("hôte relu %d fois, instance %d, source listée %d", hostScans, vmScans, src.lists)
	}
}
