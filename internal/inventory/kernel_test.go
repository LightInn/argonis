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
