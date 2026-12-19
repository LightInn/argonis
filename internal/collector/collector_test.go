package collector

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ossf/osv-schema/bindings/go/osvschema"

	"github.com/LightInn/argonis/internal/coolify"
	"github.com/LightInn/argonis/internal/docker"
	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/store"
)

type fakeDocker struct {
	containers []docker.Container
	saved      []string
}

func (f *fakeDocker) Containers(context.Context) ([]docker.Container, error) {
	return f.containers, nil
}

func (f *fakeDocker) SaveImage(_ context.Context, id, dir string) (string, error) {
	f.saved = append(f.saved, id)
	p := filepath.Join(dir, "img.tar")
	return p, os.WriteFile(p, []byte(id), 0o600)
}

type fakeCoolify struct{}

func (fakeCoolify) Resources(context.Context) ([]coolify.Resource, error) {
	return []coolify.Resource{{
		ID: 7, UUID: "app123", Name: "blog", Kind: "application", Project: "Perso / production",
		GitRepository: "LightInn/blog", GitBranch: "main", GitCommit: "0123456789abcdef",
	}}, nil
}

// fakeOSV renvoie les fiches de ../osv/testdata pour les paquets qui y figurent.
type fakeOSV struct {
	t       *testing.T
	fetched int
	mod     time.Time
	mu      sync.Mutex
}

var fixtures = map[string]string{
	"npm/lodash":        "GHSA-aaaa-bbbb-cccc",
	"Debian:12/openssl": "DEBIAN-CVE-2026-2222",
}

var files = map[string]string{
	"GHSA-aaaa-bbbb-cccc":  "GHSA-test.json",
	"DEBIAN-CVE-2026-2222": "DEBIAN-test.json",
}

func (f *fakeOSV) QueryBatch(_ context.Context, pkgs []osv.Package) ([][]osv.Ref, error) {
	out := make([][]osv.Ref, len(pkgs))
	for i, p := range pkgs {
		if id, ok := fixtures[p.Ecosystem+"/"+p.Name]; ok {
			out[i] = []osv.Ref{{ID: id, Modified: f.mod}}
		}
	}
	return out, nil
}

func (f *fakeOSV) GetVuln(_ context.Context, id string) (*osvschema.Vulnerability, []byte, error) {
	f.mu.Lock()
	f.fetched++
	f.mu.Unlock()
	raw, err := os.ReadFile("../osv/testdata/" + files[id])
	if err != nil {
		f.t.Fatal(err)
	}
	v, err := osv.ParseVuln(raw)
	return v, raw, err
}

func TestFullCycle(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	dk := &fakeDocker{containers: []docker.Container{
		{
			Name: "app123-104512345678", Image: "ghcr.io/lightinn/blog:latest", ImageID: "sha256:blog", State: "running",
			PublicPorts: []string{"0.0.0.0:3000->3000/tcp"},
		},
		{Name: "coolify-proxy", Image: "traefik:v3", ImageID: "sha256:traefik", State: "running"},
	}}
	fo := &fakeOSV{t: t, mod: time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)}
	imageScans := 0
	c := &Collector{
		Store: st, Coolify: fakeCoolify{}, OSV: fo, Node: "srv", Version: "test", Interval: time.Hour,
	}
	c.Inventorier = Inventorier{
		Runtime: dk, HostRoot: "/", HostName: "srv", TmpDir: t.TempDir(),
		ScanHost: func(context.Context, string) ([]inventory.Package, error) {
			return []inventory.Package{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1~deb12u2"}}, nil
		},
		ScanImage: func(_ context.Context, tar string) ([]inventory.Package, error) {
			imageScans++
			b, _ := os.ReadFile(tar)
			if string(b) == "sha256:blog" {
				return []inventory.Package{
					{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1~deb12u2"},
					{Ecosystem: "npm", Name: "lodash", Version: "4.17.15", Location: "app/package-lock.json"},
				}, nil
			}
			return []inventory.Package{{Ecosystem: "Go", Name: "github.com/traefik/traefik/v3", Version: "3.0.0"}}, nil
		},
	}

	if err := c.Run(ctx, KindFull); err != nil {
		t.Fatal(err)
	}
	ov, err := st.Overview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(ov.Targets) != 3 {
		t.Fatalf("cibles: %+v", ov.Targets)
	}
	// hôte : openssl ; blog : openssl + lodash ; proxy : rien
	if ov.Counts.Critical != 1 || ov.Counts.Unknown != 2 || ov.Counts.Fixable != 3 {
		t.Fatalf("compteurs: %+v", ov.Counts)
	}
	blog, err := st.TargetSummary(ctx, "srv/container:app123")
	if err != nil {
		t.Fatal(err)
	}
	if blog.CoolifyName != "blog" || blog.CoolifyGit != "LightInn/blog main @0123456789ab" || blog.Packages != 2 {
		t.Fatalf("cible blog: %+v", blog)
	}
	fs, err := st.Findings(ctx, store.FindingFilter{TargetID: "srv/container:app123", Severity: "CRITICAL"})
	if err != nil || len(fs) != 1 || fs[0].Fixed != "4.17.21" || fs[0].CVEs[0] != "CVE-2026-1111" {
		t.Fatalf("constats: %+v %v", fs, err)
	}
	if fo.fetched != 2 || imageScans != 2 {
		t.Fatalf("fiches récupérées %d, images analysées %d", fo.fetched, imageScans)
	}

	// Redéploiement : nouveau suffixe de conteneur, même image ; le proxy disparaît.
	first := fs[0].FirstSeen
	dk.containers = dk.containers[:1]
	dk.containers[0].Name = "app123-209999999999"
	if err := c.Run(ctx, KindFull); err != nil {
		t.Fatal(err)
	}
	if imageScans != 2 || fo.fetched != 2 {
		t.Fatalf("l'image et les fiches à jour ne doivent pas être relues (images %d, fiches %d)", imageScans, fo.fetched)
	}
	fs, _ = st.Findings(ctx, store.FindingFilter{TargetID: "srv/container:app123", Severity: "CRITICAL"})
	if len(fs) != 1 || !fs[0].FirstSeen.Equal(first) {
		t.Fatalf("la date de première détection doit être conservée: %+v", fs)
	}
	ov, _ = st.Overview(ctx)
	if len(ov.Targets) != 2 {
		t.Fatalf("le proxy absent ne doit plus être listé: %+v", ov.Targets)
	}

	// Fiche modifiée chez OSV : elle est relue.
	fo.mod = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) // postérieure aux deux fiches
	if err := c.Run(ctx, KindMatch); err != nil {
		t.Fatal(err)
	}
	if fo.fetched != 4 {
		t.Fatalf("fiches modifiées non relues: %d", fo.fetched)
	}
	scans, _ := st.Scans(ctx, 10)
	if len(scans) != 3 || scans[0].Kind != KindMatch || scans[0].Status != "ok" {
		t.Fatalf("historique: %+v", scans)
	}
}

func TestDockerUnavailableKeepsContainers(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	dk := &fakeDocker{containers: []docker.Container{{Name: "web", Image: "nginx", ImageID: "sha256:n", State: "running"}}}
	c := &Collector{Store: st, OSV: &fakeOSV{t: t}, Node: "srv"}
	c.Inventorier = Inventorier{
		Runtime: dk, TmpDir: t.TempDir(),
		ScanHost:  func(context.Context, string) ([]inventory.Package, error) { return nil, nil },
		ScanImage: func(context.Context, string) ([]inventory.Package, error) { return nil, nil },
	}
	if err := c.Run(ctx, KindFull); err != nil {
		t.Fatal(err)
	}
	c.Runtime = brokenDocker{}
	if err := c.Run(ctx, KindFull); err != nil {
		t.Fatal(err)
	}
	ov, _ := st.Overview(ctx)
	if len(ov.Targets) != 2 {
		t.Fatalf("Docker injoignable : les conteneurs connus doivent rester listés, got %d cibles", len(ov.Targets))
	}
	nodes, _ := st.Nodes(ctx)
	if len(nodes) != 1 || nodes[0].Role != store.RolePrimary || nodes[0].LastError == "" {
		t.Fatalf("machine principale: %+v", nodes)
	}
}

type brokenDocker struct{}

func (brokenDocker) Containers(context.Context) ([]docker.Container, error) {
	return nil, errors.New("docker injoignable")
}

func (brokenDocker) SaveImage(context.Context, string, string) (string, error) {
	return "", errors.New("non")
}

type fakeIntel struct{ kevCalls, epssCalls int }

func (f *fakeIntel) KEVCatalog(context.Context) ([]intel.KEV, error) {
	f.kevCalls++
	return []intel.KEV{{CVE: "CVE-2026-1111"}}, nil
}

func (f *fakeIntel) Scores(_ context.Context, cves []string) ([]intel.EPSS, error) {
	f.epssCalls++
	return []intel.EPSS{{CVE: "CVE-2026-1111", Score: 0.6}}, nil
}

func TestIntelRaisesPriority(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	fi := &fakeIntel{}
	c := &Collector{
		Store: st, OSV: &fakeOSV{t: t, mod: time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)}, Node: "srv",
		Intel: fi, KEV: true, EPSS: true,
	}
	c.Inventorier = Inventorier{
		Runtime: &fakeDocker{containers: []docker.Container{{
			Name: "blog", ImageID: "sha256:blog", State: "running",
			PublicPorts: []string{"0.0.0.0:3000->3000/tcp"},
		}}},
		HostName: "srv", TmpDir: t.TempDir(),
		ScanHost: func(context.Context, string) ([]inventory.Package, error) { return nil, nil },
		ScanImage: func(context.Context, string) ([]inventory.Package, error) {
			return []inventory.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"}}, nil
		},
	}
	if err := c.Run(ctx, KindFull); err != nil {
		t.Fatal(err)
	}
	fs, err := st.Findings(ctx, store.FindingFilter{})
	if err != nil || len(fs) != 1 {
		t.Fatalf("%v %v", fs, err)
	}
	if !fs[0].KEV || fs[0].EPSS != 0.6 || !fs[0].Exposed || fs[0].Level() != store.PriorityUrgent {
		t.Errorf("constat : %+v", fs[0])
	}
	// Deuxième passage : KEV et EPSS sont frais, pas de nouvel appel.
	if err := c.Run(ctx, KindMatch); err != nil {
		t.Fatal(err)
	}
	if fi.kevCalls != 1 || fi.epssCalls != 1 {
		t.Errorf("appels : KEV %d, EPSS %d", fi.kevCalls, fi.epssCalls)
	}
}
