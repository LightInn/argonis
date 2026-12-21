package collector

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/coolify"
	"github.com/LightInn/argonis/internal/docker"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// deniedCluster tient lieu d'une API Kubernetes qui refuse la liste des pods.
type deniedCluster struct{ fakeDocker }

func (*deniedCluster) ClusterName() string { return "prod" }

func (*deniedCluster) Containers(context.Context) ([]docker.Container, error) {
	return nil, errors.New("kubernetes : liste des pods : kubernetes /api/v1/pods : HTTP 403")
}

type revokedCoolify struct{}

func (revokedCoolify) Resources(context.Context) ([]coolify.Resource, error) {
	return nil, errors.New("coolify /api/v1/resources: HTTP 401")
}

// Docker lu, l'API du cluster qui refuse, Coolify au jeton révoqué : l'analyse reste « ok »,
// mais chaque source muette est relevée, comptée d'une analyse à l'autre, et devient un geste
// qui dit sa cause et sa commande. Docker, lu en entier, ne dit rien.
func TestSourcesNamed(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	dk := &fakeDocker{containers: []docker.Container{{Name: "web", Image: "nginx:1.27", ImageID: "sha256:w", State: "running"}}}
	c := &Collector{Store: st, Coolify: revokedCoolify{}, OSV: &fakeOSV{t: t}, Node: "srv-a", Version: "test", Interval: time.Hour}
	var live [][]report.Source
	c.Inventorier = Inventorier{
		Runtime: &Runtimes{Parts: []Runtime{dk, &deniedCluster{}}}, HostRoot: "/", HostName: "srv-a", TmpDir: t.TempDir(),
		ScanHost:  func(context.Context, string) ([]inventory.Package, error) { return nil, nil },
		ScanImage: func(context.Context, string) ([]inventory.Package, error) { return nil, nil },
		OnSources: func(_ context.Context, ss []report.Source) { live = append(live, ss) },
	}
	for range 2 {
		if err := c.Run(ctx, KindFull); err != nil {
			t.Fatal(err)
		}
	}
	if len(live) != 0 {
		t.Fatal("OnSources de l'appelant remplacé par le relevé au fil de l'eau : il ne doit pas être appelé")
	}
	ss, err := st.ScanSources(ctx, store.WholeFleet)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]store.ScanSource{}
	for _, s := range ss {
		got[s.Kind] = s
	}
	if d := got[report.SourceDocker]; d.Failing() || d.Items != 1 || d.Reporter != "srv-a" {
		t.Errorf("Docker lu en entier : %+v", d)
	}
	k := got[report.SourceKube]
	if !k.Failing() || k.Name != "prod" || k.Failures != 2 || k.Cause() != "403 sur /api/v1/pods" {
		t.Errorf("cluster refusé, deux analyses : %+v (%s)", k, k.Cause())
	}
	if co := got[report.SourceCoolify]; co.Failures != 2 || !strings.HasPrefix(co.Cause(), "jeton refusé") {
		t.Errorf("Coolify révoqué : %+v (%s)", co, co.Cause())
	}
	if scans, _ := st.Scans(ctx, store.WholeFleet, 1); scans[0].Status != "ok" {
		t.Errorf("une source muette n'est pas un échec de l'analyse : %+v", scans[0])
	}

	plan, err := st.Actions(ctx, "", "")
	if err != nil {
		t.Fatal(err)
	}
	titles := map[string]store.Action{}
	for _, a := range plan.Actions {
		if a.Kind == store.ActUnread {
			titles[a.Title] = a
		}
	}
	kube, ok := titles["Kubernetes du cluster prod non lu depuis 2 analyses : 403 sur /api/v1/pods"]
	if !ok {
		t.Fatalf("geste du cluster refusé absent : %v", keys(titles))
	}
	if !strings.Contains(kube.Command, "helm list -n argonis") || !strings.Contains(kube.Command, "--version <version installée>") || !strings.Contains(kube.Command, "kubectl auth can-i list pods") {
		t.Errorf("commande du ClusterRole : %q", kube.Command)
	}
	if _, ok := titles["Coolify non lu depuis 2 analyses : jeton refusé (401 sur /api/v1/resources)"]; !ok {
		t.Errorf("geste de Coolify absent : %v", keys(titles))
	}
	if len(titles) != 2 {
		t.Errorf("Docker, lu en entier, ne dit rien : %v", keys(titles))
	}
	ov, err := st.Overview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ov.UnreadSources() != 2 {
		t.Errorf("réserve de l'Aperçu : %d sources non lues", ov.UnreadSources())
	}

	// Le cluster répond de nouveau : son compte repart de zéro, son geste disparaît.
	c.Runtime = &Runtimes{Parts: []Runtime{dk}}
	c.Coolify = fakeCoolify{}
	if err := c.Run(ctx, KindFull); err != nil {
		t.Fatal(err)
	}
	ov, _ = st.Overview(ctx)
	if n := ov.UnreadSources(); n != 0 {
		t.Errorf("tout répond : %d sources non lues (%+v)", n, ov.Sources)
	}
}

// Pendant l'analyse, le relevé des moteurs est écrit dès leur liste, avant les images.
func TestSourcesLive(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	dk := &fakeDocker{containers: []docker.Container{{Name: "web", Image: "nginx:1.27", ImageID: "sha256:w", State: "running"}}}
	c := &Collector{Store: st, OSV: &fakeOSV{t: t}, Node: "srv-a", Version: "test", Interval: time.Hour}
	seen := -1
	c.Inventorier = Inventorier{
		Runtime: dk, HostRoot: "/", HostName: "srv-a", TmpDir: t.TempDir(),
		ScanHost: func(context.Context, string) ([]inventory.Package, error) { return nil, nil },
		ScanImage: func(context.Context, string) ([]inventory.Package, error) {
			ss, _ := st.ScanSources(ctx, store.WholeFleet)
			seen = len(ss)
			return nil, nil
		},
	}
	if err := c.Run(ctx, KindFull); err != nil {
		t.Fatal(err)
	}
	if seen != 1 {
		t.Fatalf("relevé pendant l'analyse des images : %d sources", seen)
	}
}

// Un moteur en échec n'empêche pas de compter les autres.
func TestRuntimeSourcesPerPart(t *testing.T) {
	ctx := context.Background()
	dk := &fakeDocker{containers: []docker.Container{{Name: "a"}, {Name: "b"}}}
	m := &Runtimes{Parts: []Runtime{dk, &deniedCluster{}}}
	cs, err := m.Containers(ctx)
	if err == nil {
		t.Fatal("un moteur muet fait échouer la liste")
	}
	ss := runtimeSources(m, cs, err, nil)
	if len(ss) != 2 || ss[0].Kind != report.SourceDocker || ss[0].Items != 2 || ss[0].Error != "" ||
		ss[1].Kind != report.SourceKube || ss[1].Name != "prod" || !strings.Contains(ss[1].Error, "HTTP 403") {
		t.Fatalf("relevé : %+v", ss)
	}
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// agentless : une source de machines dont une VM n'a pas d'agent (ses paquets ne se lisent pas).
type agentless struct{}

func (agentless) Machines(_ context.Context, host string, base Inventorier) ([]Machine, []string, error) {
	ok, vm := base, base
	ok.SkipHost, vm.SkipHost = false, false
	ok.ScanHost = func(context.Context, string) ([]inventory.Package, error) { return nil, nil }
	vm.ScanHost = func(context.Context, string) ([]inventory.Package, error) {
		return nil, errors.New("lecture de /etc/os-release (agent Incus démarré dans la VM ?) : injoignable")
	}
	return []Machine{{Name: host + ".web", Inventorier: ok}, {Name: host + ".vm1", Inventorier: vm}}, nil, nil
}

// Une source qui liste ses machines mais n'en lit pas une : comptée « lue en partie ».
func TestMachineSourceUnread(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	c := &Collector{Store: st, Node: "srv-a", Version: "test", Interval: time.Hour, Sources: []MachineSource{agentless{}}}
	c.Inventorier = Inventorier{TmpDir: t.TempDir(), HostRoot: "/", HostName: "srv-a", SkipHost: true}
	if _, err := c.Inventory(ctx); err != nil {
		t.Fatal(err)
	}
	ss, err := st.ScanSources(ctx, store.WholeFleet)
	if err != nil {
		t.Fatal(err)
	}
	if len(ss) != 1 || ss[0].Kind != report.SourceMachines || ss[0].Items != 2 || ss[0].Unread != 1 || ss[0].Failing() || !ss[0].Missing() {
		t.Fatalf("relevé : %+v", ss)
	}
	if got := ss[0].Count(); got != "2 instances, dont 1 sans ses paquets (VM sans agent ?)" {
		t.Errorf("compte : %q", got)
	}
}

// Tour 7 : Docker installé après Argonis. Les moteurs sont relus avant chaque inventaire
// (Engines) : la première analyse sans Docker ne relève que les sources coupées, la suivante lit
// les conteneurs du Docker apparu. Coolify présent sans connecteur et Incus coupé sont relevés
// avec les sources du principal ; ils ne le sont plus quand Coolify est relié.
func TestEnginesReread(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	dk := &fakeDocker{containers: []docker.Container{{Name: "web", Image: "nginx:1.27", ImageID: "sha256:w", State: "running"}}}
	c := &Collector{Store: st, OSV: &fakeOSV{t: t}, Node: "srv-a", Version: "test", Interval: time.Hour}
	e := Engines{Off: []report.Source{
		{Kind: report.SourceCoolify, Off: true},
		{Kind: report.SourceIncus, Off: true},
		{Kind: report.SourceKube, Off: true, Node: "srv-a"},
	}}
	calls := 0
	c.Inventorier = Inventorier{
		HostRoot: "/", HostName: "srv-a", TmpDir: t.TempDir(),
		ScanHost:  func(context.Context, string) ([]inventory.Package, error) { return nil, nil },
		ScanImage: func(context.Context, string) ([]inventory.Package, error) { return nil, nil },
		Engines:   func(context.Context) Engines { calls++; return e },
	}
	sources := func() map[string]store.ScanSource {
		t.Helper()
		ss, err := st.ScanSources(ctx, store.WholeFleet)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]store.ScanSource{}
		for _, s := range ss {
			got[s.Kind] = s
		}
		return got
	}
	if err := c.Run(ctx, KindFull); err != nil {
		t.Fatal(err)
	}
	got := sources()
	if len(got) != 3 || !got[report.SourceKube].Off || !got[report.SourceCoolify].Off || !got[report.SourceIncus].Off {
		t.Fatalf("sans moteur, les sources coupées : %+v", got)
	}

	e.Runtime = dk // Docker installé entre deux analyses
	c.Coolify = fakeCoolify{}
	if err := c.Run(ctx, KindFull); err != nil {
		t.Fatal(err)
	}
	got = sources()
	if d := got[report.SourceDocker]; d.Off || d.Items != 1 {
		t.Errorf("Docker apparu, lu : %+v", d)
	}
	if co := got[report.SourceCoolify]; co.Off {
		t.Errorf("Coolify relié : plus une source coupée : %+v", co)
	}
	if !got[report.SourceIncus].Off || !got[report.SourceKube].Off {
		t.Errorf("Incus et le nœud toujours coupés : %+v", got)
	}
	if _, err := st.TargetSummary(ctx, "srv-a/container:web"); err != nil {
		t.Errorf("conteneur du Docker apparu absent : %v", err)
	}
	if calls < 2 {
		t.Errorf("moteurs relus %d fois", calls)
	}
}
