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
