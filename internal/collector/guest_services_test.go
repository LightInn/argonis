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

// sshdProc : un sshd (PID pid, espace de montage ns) qui tient la socket inode, sous proc.
func sshdProc(t *testing.T, proc, pid, ns, inode string) {
	t.Helper()
	fakeTree(t, proc, map[string]string{pid + "/comm": "sshd\n", pid + "/fd/.keep": ""}, map[string]string{
		pid + "/ns/mnt": ns,
		pid + "/exe":    "/usr/sbin/sshd",
		pid + "/fd/3":   "socket:[" + inode + "]",
	})
}

// tcpListen : une table /proc/net/tcp avec une socket qui écoute sur 0.0.0.0:22.
func tcpListen(inode string) string { return tcpListenOn("0016", inode) }

// tcpListenOn : la même, sur le port donné en hexadécimal.
func tcpListenOn(port, inode string) string {
	return "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000:" + port + " 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 " + inode + " 1 0000000000000000 100 0 0 10 0\n"
}

// Les services d'une instance sont lus dans l'instance, jamais sur l'hôte : un sshd de l'hôte
// ne fait pas tourner celui de l'instance (geste urgent faux sinon). Un conteneur se lit dans le
// /proc de l'hôte, rapporté à son init prouvé par son cgroup : ses processus (même espace de
// montage), ses sockets (espace réseau de l'init). Le /proc de l'invité, que son root peut
// recouvrir, n'est jamais lu. Une VM, ou un PID qui n'est pas le sien, laisse l'état inconnu.
func TestGuestServicesNotHost(t *testing.T) {
	const hostNS, guestNS = "mnt:[4026531841]", "mnt:[4026532500]"
	host := t.TempDir()
	proc := filepath.Join(host, "proc")
	// L'hôte : son init, son sshd (inode 7001) et ses sockets.
	// Espaces de PID : celui de l'hôte, celui de web1 (son init et ses processus).
	fakeTree(t, proc, map[string]string{"net/tcp": tcpListen("7001")}, map[string]string{
		"1/ns/mnt": hostNS, "1/ns/pid": "pid:[4026531836]", "80/ns/pid": "pid:[4026531836]",
		"4242/ns/pid": "pid:[4026532600]", "4300/ns/pid": "pid:[4026532600]",
	})
	sshdProc(t, proc, "80", hostNS, "7001")
	// web1 : conteneur, init 4242, son sshd 4300 (inode 9001 dans l'espace réseau de l'init).
	fakeTree(t, proc, map[string]string{
		"4242/cgroup":             "0::/lxc.payload.web1/init.scope\n",
		"4242/comm":               "systemd\n",
		"4242/net/tcp":            tcpListen("9001"),
		"4242/net/fib_trie":       "Main:\n  +-- 0.0.0.0/0 3 0 4\n     |-- 10.167.153.190\n        /32 host LOCAL\n",
		"4242/root/usr/sbin/sshd": "",
	}, map[string]string{"4242/ns/mnt": guestNS})
	sshdProc(t, proc, "4300", guestNS, "9001")
	// Le /proc que web1 se donne (son root peut le recouvrir) : un faux sshd, jamais lu.
	sshdProc(t, filepath.Join(proc, "4242", "root", "proc"), "66", guestNS, "6666")
	fakeTree(t, filepath.Join(proc, "4242", "root", "proc"), map[string]string{"net/tcp": tcpListenOn("08AE", "6666")}, nil) // 2222
	// edge : le PID annoncé est celui d'un autre conteneur (réutilisé) : rien n'est lu.
	fakeTree(t, proc, map[string]string{"5151/cgroup": "0::/lxc.payload.autre\n", "5151/net/tcp": tcpListen("9001")},
		map[string]string{"5151/ns/mnt": guestNS})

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
