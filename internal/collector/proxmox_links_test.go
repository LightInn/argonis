package collector

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/LightInn/argonis/internal/proxmox"
)

// Debian et Alpine livrent /etc/os-release en lien vers ../usr/lib/os-release (relatif ; d'autres
// systèmes l'écrivent en absolu). Le conteneur Proxmox, lu par sa racine (os.Root), doit garder
// sa distribution dans les deux cas : sans elle, ses paquets n'auraient aucune faille (scanner
// réel, SCALIBR).
func TestProxmoxOSReleaseLink(t *testing.T) {
	status := "Package: libssl3\nStatus: install ok installed\nArchitecture: amd64\nSource: openssl\nVersion: 3.0.11-1~deb12u2\nDescription: x\n"
	for name, target := range map[string]string{"relatif": "../usr/lib/os-release", "absolu": "/usr/lib/os-release"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, map[string]string{"proc/4242/cgroup": "0::/lxc/101/ns/init.scope\n"})
			rootfs := filepath.Join(root, "proc", "4242", "root")
			writeTree(t, rootfs, map[string]string{
				"usr/lib/os-release":  "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n",
				"var/lib/dpkg/status": status,
			})
			if err := os.MkdirAll(filepath.Join(rootfs, "etc"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(rootfs, "etc", "os-release")); err != nil {
				t.Fatal(err)
			}
			src := &ProxmoxSource{Root: root}
			pkgs, err := src.scanLXC(context.Background(), proxmox.Guest{VMID: 101, Kind: proxmox.KindLXC, Status: "running", PID: 4242})
			if err != nil {
				t.Fatal(err)
			}
			if len(pkgs) == 0 || pkgs[0].Ecosystem != "Debian:12" {
				t.Fatalf("distribution perdue : %+v", pkgs)
			}
		})
	}
}

// L'init d'un conteneur Proxmox se prouve par son cgroup (lxc/<vmid>, lxc.payload.<vmid> pour
// LXC seul, cgroup v1 compris) : un PID réutilisé par le nœud, ou celui d'un autre conteneur,
// ne prête ni sa racine ni ses services au conteneur.
func TestProxmoxInitProof(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"proc/10/cgroup": "0::/lxc/101/ns/init.scope\n",
		"proc/11/cgroup": "0::/lxc.payload.101\n",
		"proc/12/cgroup": "12:pids:/lxc/101\n4:memory:/lxc/101\n",
		"proc/13/cgroup": "0::/lxc/1010/ns\n",
		"proc/14/cgroup": "0::/system.slice/sshd.service\n",
		"proc/15/cgroup": "0::/user.slice/lxc/101x\n",
	})
	src := &ProxmoxSource{Root: root}
	for pid, want := range map[int]bool{10: true, 11: true, 12: true, 13: false, 14: false, 15: false, 16: false, 0: false} {
		got := src.initProc(proxmox.Guest{VMID: 101, Kind: proxmox.KindLXC, PID: pid}) != ""
		if got != want {
			t.Errorf("PID %d : prouvé %v, attendu %v", pid, got, want)
		}
	}
	if r := src.lxcRoot(proxmox.Guest{VMID: 101, PID: 14}); r != filepath.Join(root, "var/lib/lxc/101/rootfs") {
		t.Errorf("PID réutilisé : racine %s", r)
	}
}
