package collector

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/LightInn/argonis/internal/incus"
	"github.com/LightInn/argonis/internal/intrusion"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/services"
)

// fakeTree écrit des fichiers et des liens sous root.
func fakeTree(t *testing.T, root string, files, links map[string]string) {
	t.Helper()
	for rel, body := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for rel, target := range links {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
	}
}

// Un sshd qui écoute sur 0.0.0.0:22 (inode 7001), sous le /proc donné.
func sshdProc(t *testing.T, proc, netDir string) {
	t.Helper()
	fakeTree(t, proc, map[string]string{
		netDir + "/tcp": "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
			"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 7001 1 0000000000000000 100 0 0 10 0\n",
		"80/comm":     "sshd\n",
		"80/fd/.keep": "",
	}, map[string]string{
		"1/ns/mnt":  "mnt:[4026531841]",
		"80/ns/mnt": "mnt:[4026531841]",
		"80/exe":    "/usr/sbin/sshd",
		"80/fd/3":   "socket:[7001]",
	})
}

// Les services d'une instance sont lus dans l'instance, jamais sur l'hôte : un sshd de l'hôte
// ne fait pas tourner celui de l'instance (geste urgent faux sinon). Un conteneur se lit par le
// /proc de son init, prouvé par son cgroup ; une VM, ou un PID qui n'est pas le sien, laisse
// l'état inconnu.
func TestGuestServicesNotHost(t *testing.T) {
	host := t.TempDir()
	sshdProc(t, filepath.Join(host, "proc"), "net") // le sshd de l'hôte
	// web1 : conteneur, init 4242, avec son propre sshd (lu par son /proc, net sous 1/net).
	fakeTree(t, filepath.Join(host, "proc", "4242"), map[string]string{"cgroup": "0::/lxc.payload.web1\n"}, nil)
	sshdProc(t, filepath.Join(host, "proc", "4242", "root", "proc"), "1/net")
	fakeTree(t, filepath.Join(host, "proc", "4242", "root", "proc"), map[string]string{
		"1/net/fib_trie": "Main:\n  +-- 0.0.0.0/0 3 0 4\n     |-- 10.167.153.190\n        /32 host LOCAL\n",
	}, nil)
	// edge : le PID annoncé est celui d'un autre conteneur (réutilisé) : rien n'est lu.
	fakeTree(t, filepath.Join(host, "proc", "5151"), map[string]string{"cgroup": "0::/lxc.payload.autre\n"}, nil)
	sshdProc(t, filepath.Join(host, "proc", "5151", "root", "proc"), "1/net")

	pkg := []inventory.Package{{
		Ecosystem: "Debian:12", Name: "openssh", Version: "1:9.2p1-2+deb12u3",
		PURL: "pkg:deb/debian/openssh-server@1:9.2p1-2+deb12u3?arch=amd64&distro=bookworm&source=openssh",
	}}
	src := &IncusSource{Root: host, API: fakeIncus{}, ScanTree: func(context.Context, string) ([]inventory.Package, error) { return pkg, nil }}
	base := Inventorier{HostRoot: host, TmpDir: t.TempDir()}
	for _, c := range []struct {
		in   incus.Instance
		want string
	}{
		{incus.Instance{Name: "web1", Type: "container", Status: "Running", PID: 4242}, services.StateRunning},
		{incus.Instance{Name: "edge", Type: "container", Status: "Running", PID: 5151}, ""},
		{incus.Instance{Name: "vm1", Type: "virtual-machine", Status: "Running"}, ""},
	} {
		iv, _ := src.inventorier(context.Background(), base, c.in)
		iv.ScanHost = func(context.Context, string) ([]inventory.Package, error) { return pkg, nil }
		var r report.Report
		if err := iv.host(context.Background(), &r); err != nil {
			t.Fatal(err)
		}
		if len(r.Services) != 1 || r.Services[0].State != c.want {
			t.Errorf("%s : services %+v, état attendu %q", c.in.Name, r.Services, c.want)
			continue
		}
		if c.want == "" && (r.HostListen != nil || len(r.Services[0].Listen) > 0) {
			t.Errorf("%s : ports de l'hôte prêtés à l'instance : %+v %+v", c.in.Name, r.Services, r.HostListen)
		}
		if c.want != "" && (len(r.Services[0].Listen) != 1 || r.Services[0].Listen[0] != "0.0.0.0:22") {
			t.Errorf("%s : ports de l'instance : %+v", c.in.Name, r.Services[0].Listen)
		}
		// Ses adresses, pour juger l'exposition : celles de l'instance (pont privé), pas de l'hôte.
		if want := c.want != ""; want != (len(r.Addresses) == 1 && r.Addresses[0] == "10.167.153.190") {
			t.Errorf("%s : adresses %v", c.in.Name, r.Addresses)
		}
	}
}

// Le contrôle des ports d'un conteneur Incus lit le /proc/net de son init depuis l'hôte (l'API
// des fichiers ne lit pas /proc) ; sans init prouvé, il est « indisponible ici », pas promis.
func TestIncusReaderProcNet(t *testing.T) {
	host := t.TempDir()
	fakeTree(t, filepath.Join(host, "proc", "4242"), map[string]string{
		"cgroup":  "0::/lxc.payload.clients_app\n",
		"net/tcp": "  sl  local_address\n",
	}, nil)
	src := &IncusSource{Root: host}
	in := incus.Instance{Name: "app", Project: "clients", Type: "container", Status: "Running", PID: 4242}
	proc := src.initProc(in)
	if proc == "" {
		t.Fatal("init du conteneur d'un projet non reconnu")
	}
	r := IncusReader{In: in, Proc: proc}
	if b, err := r.Read(context.Background(), "/proc/net/tcp", 1<<20); err != nil || string(b) != "  sl  local_address\n" {
		t.Errorf("/proc/net/tcp : %q %v", b, err)
	}
	r.Proc = ""
	if _, err := r.Read(context.Background(), "/proc/net/tcp", 1<<20); err == nil || !isUnavailable(err) {
		t.Errorf("sans init : %v", err)
	}
	if src.initProc(incus.Instance{Name: "app", Type: "container", PID: 4242}) != "" {
		t.Error("le cgroup d'une instance d'un autre projet prouve le PID")
	}
}

func isUnavailable(err error) bool { return errors.Is(err, intrusion.ErrUnavailable) }
