package collector

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"

	"github.com/LightInn/argonis/internal/docker"

	"github.com/LightInn/argonis/internal/incus"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/kube"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

type fakeIncus struct {
	files   map[string]map[string]string
	webDown *bool // l'instance « web » est arrêtée
}

func (f fakeIncus) Instances(context.Context) ([]incus.Instance, error) {
	web := "Running"
	if f.webDown != nil && *f.webDown {
		web = "Stopped"
	}
	return []incus.Instance{
		{Name: "web", Type: "virtual-machine", Status: web, Addresses: []string{"10.0.0.5"}},
		{Name: "off", Type: "container", Status: "Stopped"},
		{Name: "k3s-1", Type: "virtual-machine", Status: "Running", Addresses: []string{"10.0.0.6"}},
		{Name: "db", Project: "lab", Type: "container", Status: "Running"},
	}, nil
}

func (f fakeIncus) ReadFile(_ context.Context, inst incus.Instance, p string) ([]byte, error) {
	in := inst.Name
	if s, ok := f.files[in][p]; ok {
		return []byte(s), nil
	}
	return nil, incus.ErrNotFound
}

func TestIncusInventory(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	osr := "ID=debian\nVERSION_ID=12\n"
	files := map[string]map[string]string{
		"web":   {"/etc/os-release": osr, "/var/lib/dpkg/status": "Package: openssl\n"},
		"db":    {"/etc/os-release": osr, "/var/lib/dpkg/status": "y"},
		"k3s-1": {"/etc/os-release": osr, "/var/lib/dpkg/status": "x", k3sKubeconfig: "clusters:\n- cluster: {certificate-authority-data: Zm9v}\nusers:\n- user: {token: abc}\n"},
	}
	scanned := map[string]bool{}
	webDown := false
	src := &IncusSource{
		API: fakeIncus{files, &webDown},
		ScanTree: func(_ context.Context, root string) ([]inventory.Package, error) {
			b, _ := os.ReadFile(filepath.Join(root, "var/lib/dpkg/status"))
			scanned[string(b)] = true
			return []inventory.Package{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1"}}, nil
		},
		Kube: func(incus.Instance, incus.Kubeconfig) (Runtime, error) {
			return fakeK8s{}, nil
		},
	}
	c := &Collector{Store: st, Node: "hote", Version: "t", Interval: time.Hour, Sources: []MachineSource{src}}
	c.Inventorier = Inventorier{
		TmpDir: t.TempDir(), HostRoot: "/", HostName: "hote",
		ScanHost: func(context.Context, string) ([]inventory.Package, error) { return nil, nil },
		ScanImage: func(context.Context, string) ([]inventory.Package, error) {
			return []inventory.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"}}, nil
		},
	}
	if w, err := c.Inventory(ctx); err != nil || len(w) != 0 {
		t.Fatalf("avertissements : %v, %v", w, err)
	}
	ov, err := st.Overview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tg := range ov.Targets {
		names[tg.Node+"|"+tg.Name] = true
		if tg.Name == "prod/api" && tg.Project != "shop" {
			t.Errorf("projet du pod : %q", tg.Project)
		}
	}
	for _, want := range []string{"hote.web|web", "hote.k3s-1|k3s-1", "hote.k3s-1|prod/api", "hote.lab.db|db"} {
		if !names[want] {
			t.Errorf("cible absente : %s (reçu %v)", want, names)
		}
	}
	if names["hote.off|off"] {
		t.Error("une instance arrêtée ne doit pas être inventoriée")
	}
	if !scanned["Package: openssl\n"] {
		t.Error("base dpkg de la VM non transmise au scanner")
	}

	// L'instance « web » s'arrête : elle quitte la liste des machines et des cibles.
	webDown = true
	if _, err := c.Inventory(ctx); err != nil {
		t.Fatal(err)
	}
	ov, _ = st.Overview(ctx)
	for _, tg := range ov.Targets {
		if tg.Node == "hote.web" {
			t.Fatalf("cible d'une instance arrêtée encore présente : %+v", tg)
		}
	}
	nodes, _ := st.Nodes(ctx, store.WholeFleet)
	for _, n := range nodes {
		if n.Name == "hote.web" {
			t.Fatal("machine d'une instance arrêtée encore listée")
		}
	}
}

type fakeK8s struct{}

func (fakeK8s) Containers(context.Context) ([]docker.Container, error) {
	return []docker.Container{{
		Name: "prod/api", Image: "ghcr.io/me/api:1", ImageID: "sha256:aa", State: "running",
		Labels: map[string]string{NamespaceLabel: "prod", "app.kubernetes.io/part-of": "shop"},
	}}, nil
}

func (fakeK8s) SaveImage(_ context.Context, id, dir string) (string, error) {
	p := filepath.Join(dir, "i.tar")
	return p, os.WriteFile(p, []byte(id), 0o600)
}

// Le collecteur tourne sur l'hôte Incus : les identifiants de registre des nœuds k3s se lisent
// dans la VM (comme le kubeconfig), pas sur le disque de l'hôte.
func TestIncusReadsRegistriesFromInstance(t *testing.T) {
	ctx := context.Background()
	osr := "ID=debian\nVERSION_ID=12\n"
	files := map[string]map[string]string{
		"k3s-1": {
			"/etc/os-release": osr, "/var/lib/dpkg/status": "x",
			k3sKubeconfig:                      "clusters:\n- cluster: {certificate-authority-data: Zm9v}\nusers:\n- user: {token: abc}\n",
			"/etc/rancher/k3s/registries.yaml": "configs:\n  harbor.x:\n    auth: {username: robot, password: pw}\n",
		},
	}
	webDown := false
	src := &IncusSource{
		API:      fakeIncus{files, &webDown},
		ScanTree: func(context.Context, string) ([]inventory.Package, error) { return nil, nil },
		Kube:     func(incus.Instance, incus.Kubeconfig) (Runtime, error) { return &kube.Client{Cluster: "lab"}, nil },
	}
	base := Inventorier{TmpDir: t.TempDir(), HostRoot: "/", HostName: "hote"}
	machines, _, err := src.Machines(ctx, "hote", base)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, m := range machines {
		cl, ok := m.Inventorier.Runtime.(*kube.Client)
		if !ok {
			continue
		}
		found = true
		reg, _ := name.NewRegistry("harbor.x")
		a, _ := cl.Registries.Resolve(reg)
		if cfg, _ := a.Authorization(); cfg.Username != "robot" {
			t.Fatalf("identifiants de la VM non transmis : %+v", cfg)
		}
		// L'instance est un nœud du cluster : sa machine le porte (dossiers, geste de k3s).
		if d := m.Inventorier.HostDeploy; d == nil || d.Cluster != "lab" || d.Runtime != report.RuntimeIncusHost {
			t.Errorf("cluster de l'instance : %+v", d)
		}
	}
	if !found {
		t.Fatal("aucune machine k3s")
	}
}

// Un secondaire installé dans l'instance k3s rapporte déjà les pods de son nœud : le
// principal ne les lit pas une seconde fois, sauf si ce secondaire a ARGONIS_K3S=false, ou
// s'il est silencieux (arrêté, désappairé) : alors le principal les lit et le dit.
func TestIncusLeavesPodsToInstanceSecondary(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	kc := "clusters:\n- cluster: {certificate-authority-data: Zm9v}\nusers:\n- user: {token: abc}\n"
	files := map[string]map[string]string{"k3s-1": {
		k3sKubeconfig: kc, "/etc/hostname": "k3s-1\n",
		"/etc/argonis/secondary.env": "ARGONIS_PRIMARY_URL=https://p:8485\n",
	}}
	seen := now.Add(-30 * time.Minute)
	nodes := func(context.Context) ([]store.Node, error) {
		return []store.Node{{Name: "k3s-1", Role: store.RoleSecondary, LastSeen: seen, Interval: time.Hour}}, nil
	}
	src := &IncusSource{
		API: fakeIncus{files: files}, Nodes: nodes, Now: func() time.Time { return now },
		Kube: func(incus.Instance, incus.Kubeconfig) (Runtime, error) { return fakeK8s{}, nil },
	}
	in := incus.Instance{Name: "k3s-1", Status: "Running"}
	if iv, w := src.inventorier(ctx, Inventorier{}, in); iv.Runtime != nil || w != "" {
		t.Fatalf("pods lus par le principal alors que le secondaire vivant les rapporte (%q)", w)
	}

	seen = now.Add(-5 * time.Hour) // silencieux depuis plus de trois intervalles
	iv, w := src.inventorier(ctx, Inventorier{}, in)
	if iv.Runtime == nil || !strings.Contains(w, "n'a rien envoyé récemment") {
		t.Fatalf("secondaire silencieux : le principal doit lire les pods et le dire (%q)", w)
	}

	seen = now.Add(-time.Minute)
	files["k3s-1"]["/etc/argonis/secondary.env"] += "ARGONIS_NODE_NAME=autre-nom\n" // pas celui du principal
	if iv, _ := src.inventorier(ctx, Inventorier{}, in); iv.Runtime == nil {
		t.Fatal("secondaire inconnu du principal : le principal doit lire les pods")
	}

	files["k3s-1"]["/etc/argonis/argonis.env"] = "ARGONIS_K3S=\"false\"\n"
	if iv, w := src.inventorier(ctx, Inventorier{}, in); iv.Runtime == nil || w != "" {
		t.Fatalf("secondaire avec ARGONIS_K3S=false : le principal lit les pods sans alerte (%q)", w)
	}
}
