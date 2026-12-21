package collector

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/proxmox"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

type fakeProxmox []proxmox.Guest

func (f fakeProxmox) Guests(context.Context) ([]proxmox.Guest, error) { return f, nil }

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, body := range files {
		dst := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// Les conteneurs LXC démarrés sont inventoriés par leur système de fichiers ; une VM démarrée
// demande un secondaire, sauf si un secondaire de son nom envoie déjà.
func TestProxmoxSource(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	root := t.TempDir()
	osr := "ID=debian\nVERSION_ID=12\n"
	// 101 : lu par /proc/<pid>/root ; 103 : par le rootfs de LXC.
	writeTree(t, root, map[string]string{
		"proc/4242/root/etc/os-release":         osr,
		"proc/4242/root/var/lib/dpkg/status":    "Package: openssl\n",
		"var/lib/lxc/103/rootfs/etc/os-release": osr,
		"var/lib/lxc/104/rootfs/etc/os-release": osr,
		"secret-du-noeud":                       "Package: secret\n",
	})
	// Le conteneur 104 tente de faire lire au nœud un fichier hors de sa racine.
	if err := os.MkdirAll(filepath.Join(root, "var/lib/lxc/104/rootfs/var/lib/dpkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../../../../secret-du-noeud", filepath.Join(root, "var/lib/lxc/104/rootfs/var/lib/dpkg/status")); err != nil {
		t.Fatal(err)
	}
	writeTree(t, root, map[string]string{"var/lib/lxc/103/rootfs/var/lib/dpkg/status": "Package: zlib\n"})

	nodes := func(context.Context) ([]store.Node, error) {
		return []store.Node{{Name: "app", Role: store.RoleSecondary, LastSeen: now.Add(-time.Hour), Interval: time.Hour}}, nil
	}
	var scanned []string
	src := &ProxmoxSource{
		API: fakeProxmox{
			{VMID: 101, Name: "web", Kind: proxmox.KindLXC, Status: "running", PID: 4242},
			{VMID: 102, Name: "vieux", Kind: proxmox.KindLXC, Status: "stopped"},
			{VMID: 103, Kind: proxmox.KindLXC, Status: "running"},
			{VMID: 104, Name: "malin", Kind: proxmox.KindLXC, Status: "running"},
			{VMID: 200, Name: "win", Kind: proxmox.KindVM, Status: "running"},
			{VMID: 201, Name: "app", Kind: proxmox.KindVM, Status: "running"},
			{VMID: 202, Name: "eteinte", Kind: proxmox.KindVM, Status: "stopped"},
			{VMID: 203, Name: "routeur", Kind: proxmox.KindVM, Status: "running"},
			{VMID: 204, Name: "pfsense", Kind: proxmox.KindVM, Status: "running"},
			{VMID: 105, Name: "ignore", Kind: proxmox.KindLXC, Status: "running"},
		},
		Ignore: []string{"204", "routeur", "ignore"},
		Root:   root, Nodes: nodes, Now: func() time.Time { return now },
		ScanTree: func(_ context.Context, tree string) ([]inventory.Package, error) {
			b, _ := os.ReadFile(filepath.Join(tree, "var/lib/dpkg/status"))
			scanned = append(scanned, string(b))
			return []inventory.Package{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1"}}, nil
		},
	}
	ms, warns, err := src.Machines(ctx, "pve1", Inventorier{SkipHost: true, Runtime: fakeK8s{}})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, m := range ms {
		names = append(names, m.Name)
		if m.Inventorier.Runtime != nil || m.Inventorier.SkipHost {
			t.Errorf("%s : le Docker du nœud ne doit pas passer pour celui du conteneur", m.Name)
		}
		if d := m.Inventorier.HostDeploy; d == nil || d.Runtime != report.RuntimeProxmox || d.Instance == "" || d.InstanceType != report.InstanceContainer || !m.Inventorier.guest() {
			t.Errorf("%s : déploiement %+v", m.Name, d)
		}
		if _, err := m.Inventorier.ScanHost(ctx, ""); err != nil {
			t.Errorf("%s : %v", m.Name, err)
		}
	}
	if !slices.Equal(names, []string{"pve1.web", "pve1.ct103", "pve1.malin"}) {
		t.Fatalf("machines : %v", names)
	}
	if !slices.Equal(scanned, []string{"Package: openssl\n", "Package: zlib\n", ""}) {
		t.Fatalf("bases lues : %q (le lien qui sort du conteneur 104 ne doit pas être suivi)", scanned)
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "VM 200 « win » ne se lit") || !strings.Contains(warns[0], "connectors.proxmox_ignore") {
		t.Fatalf("avertissements : %q", warns)
	}
}

// fixedSource rend toujours les mêmes machines.
type fixedSource []string

func (f fixedSource) Machines(_ context.Context, host string, base Inventorier) ([]Machine, []string, error) {
	var out []Machine
	for _, n := range f {
		out = append(out, Machine{Name: host + "." + n, Inventorier: base})
	}
	return out, nil, nil
}

// Deux sources (Incus et Proxmox) : aucune n'oublie les machines de l'autre.
func TestSourcesKeepEachOthersMachines(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	c := &Collector{Store: st, Node: "hote", Version: "t", Interval: time.Hour, Sources: []MachineSource{fixedSource{"incus1"}, fixedSource{"ct101"}}}
	c.Inventorier = Inventorier{
		TmpDir: t.TempDir(), HostRoot: "/", HostName: "hote",
		ScanHost: func(context.Context, string) ([]inventory.Package, error) {
			return []inventory.Package{{Ecosystem: "Debian:12", Name: "zlib", Version: "1"}}, nil
		},
	}
	for range 2 {
		if _, err := c.Inventory(ctx); err != nil {
			t.Fatal(err)
		}
	}
	nodes, err := st.Nodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, n := range nodes {
		names = append(names, n.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"hote", "hote.ct101", "hote.incus1"}) {
		t.Fatalf("machines : %v", names)
	}
}

// Une base de paquets démesurée ou une FIFO ne fait ni gonfler ni attendre le collecteur.
func TestReadCapped(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "gros"), make([]byte, 2048), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o644); err != nil {
		t.Skip("pas de FIFO ici :", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if b, err := readCapped(root, "gros", 4096); err != nil || len(b) != 2048 {
		t.Fatalf("sous le plafond : %d, %v", len(b), err)
	}
	if _, err := readCapped(root, "gros", 1024); err == nil {
		t.Fatal("plafond dépassé accepté")
	}
	done := make(chan error, 1)
	go func() { _, err := readCapped(root, "fifo", 1024); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO lue comme une base")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("la FIFO bloque la lecture")
	}
}
