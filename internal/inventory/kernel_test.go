package inventory

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const dpkgStatusKernels = `Package: linux-modules-6.8.0-137-generic
Status: install ok installed
Source: linux
Version: 6.8.0-137.137

Package: linux-modules-6.8.0-155-generic
Status: install ok installed
Source: linux
Version: 6.8.0-155.155

Package: linux-image-6.8.0-155-generic
Status: install ok installed
Source: linux-signed (6.8.0-155.155)
Version: 6.8.0-155.155

Package: linux-headers-6.8.0-155-generic
Status: install ok installed
Source: linux
Version: 6.8.0-155.155

Package: linux-modules-6.8.0-160-generic
Status: deinstall ok config-files
Source: linux
Version: 6.8.0-160.160

Package: linux-firmware
Status: install ok installed
Source: linux-firmware
Version: 20240318.git3b128b60.0ubuntu2.30
`

func kernelRoot(t *testing.T, release, status string, reboot bool) string {
	t.Helper()
	root := t.TempDir()
	for p, c := range map[string]string{
		"proc/sys/kernel/osrelease": release + "\n",
		"var/lib/dpkg/status":       status,
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, p), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if reboot {
		_ = os.MkdirAll(filepath.Join(root, "var/run"), 0o755)
		_ = os.WriteFile(filepath.Join(root, "var/run/reboot-required"), nil, 0o644)
	}
	return root
}

// Le noyau en cours se reconnaît aux paquets dpkg qui portent son nom de version : leur
// source et leur version disent quel paquet « linux » est celui qui tourne.
func TestRunningKernel(t *testing.T) {
	k := RunningKernelAt(kernelRoot(t, "6.8.0-155-generic", dpkgStatusKernels, true))
	if k.Release != "6.8.0-155-generic" || !k.RebootRequired {
		t.Fatalf("%+v", k)
	}
	want := []string{"linux 6.8.0-155.155", "linux-signed 6.8.0-155.155"}
	got := slices.Clone(k.Packages)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("paquets du noyau en cours %v, attendu %v", got, want)
	}
}

// Sans paquet reconnu, rien n'est conclu (RPM, Alpine, noyau d'un autre hôte).
func TestRunningKernelUnknown(t *testing.T) {
	k := RunningKernelAt(kernelRoot(t, "5.15.0-1-generic", dpkgStatusKernels, false))
	if len(k.Packages) != 0 || k.RebootRequired {
		t.Fatalf("%+v", k)
	}
	if k := RunningKernelAt(t.TempDir()); k.Release != "" || len(k.Packages) != 0 {
		t.Fatalf("racine vide : %+v", k)
	}
}

// Debian n'écrit pas /var/run/reboot-required : un noyau installé plus récent que celui qui
// tourne suffit à dire qu'un redémarrage attend. Ubuntu dit quels paquets l'ont demandé.
func TestRebootRequiredByNewerKernel(t *testing.T) {
	status := `Package: linux-image-6.12.48+deb13-amd64
Status: install ok installed
Source: linux-signed-amd64 (6.12.48+1)
Version: 6.12.48-1

Package: linux-image-6.12.57+deb13-amd64
Status: install ok installed
Source: linux-signed-amd64 (6.12.57+1)
Version: 6.12.57-1

Package: linux-image-amd64
Status: install ok installed
Source: linux-signed-amd64 (6.12.57+1)
Version: 6.12.57-1
`
	if k := RunningKernelAt(kernelRoot(t, "6.12.48+deb13-amd64", status, false)); !k.RebootRequired {
		t.Errorf("noyau plus récent installé : %+v", k)
	}
	if k := RunningKernelAt(kernelRoot(t, "6.12.57+deb13-amd64", status, false)); k.RebootRequired {
		t.Errorf("le noyau le plus récent tourne : %+v", k)
	}
	// Dans un conteneur, le noyau est celui de l'hôte : une image installée n'y démarrera pas.
	lxc := kernelRoot(t, "6.12.48+deb13-amd64", status, false)
	if err := os.MkdirAll(filepath.Join(lxc, "run/systemd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lxc, "run/systemd/container"), []byte("lxc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if k := RunningKernelAt(lxc); k.RebootRequired {
		t.Errorf("conteneur : pas de redémarrage pour une image qu'il ne démarre pas : %+v", k)
	}
	root := kernelRoot(t, "6.8.0-155-generic", dpkgStatusKernels, true)
	if err := os.WriteFile(filepath.Join(root, "var/run/reboot-required.pkgs"), []byte("linux-image-6.8.0-160-generic\nlibc6\nlibc6\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if k := RunningKernelAt(root); !slices.Equal(k.RebootPkgs, []string{"linux-image-6.8.0-160-generic", "libc6"}) {
		t.Errorf("paquets qui demandent le redémarrage : %v", k.RebootPkgs)
	}
}

func TestLivepatches(t *testing.T) {
	root := t.TempDir()
	for name, enabled := range map[string]string{"lkp_Ubuntu_6_8_0_100_100_generic_123": "1\n", "kpatch_ancien": "0\n"} {
		dir := filepath.Join(root, "sys/kernel/livepatch", name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "enabled"), []byte(enabled), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := RunningKernelAt(root).Livepatch; len(got) != 1 || got[0] != "lkp_Ubuntu_6_8_0_100_100_generic_123" {
		t.Errorf("correctifs à chaud : %v", got)
	}
}
