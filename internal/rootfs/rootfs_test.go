package rootfs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

func write(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, target, p string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
}

// La racine d'un invité, vue de l'hôte : un lien absolu y désigne un fichier de l'invité, jamais
// de l'hôte ; « .. » s'arrête à sa racine.
func TestLinksStayInRoot(t *testing.T) {
	host := t.TempDir()
	write(t, filepath.Join(host, "etc/shadow"), "root:$y$hôte:20000:0:99999:7:::\n")
	guest := filepath.Join(host, "invite")
	write(t, filepath.Join(guest, "usr/lib/os-release"), "ID=debian\n")
	link(t, "../usr/lib/os-release", filepath.Join(guest, "etc/os-release"))
	link(t, "/usr/lib/os-release", filepath.Join(guest, "etc/os-release-absolu"))
	// À travers /proc/<pid>/root, ce lien absolu (« /etc/shadow ») mènerait à celui de l'hôte :
	// ici, la racine de l'invité étant un dossier de l'hôte, son chemin complet en tient lieu.
	link(t, filepath.Join(host, "etc/shadow"), filepath.Join(guest, "etc/apt/apt.conf.d/50lien"))
	link(t, "../../../../etc/shadow", filepath.Join(guest, "etc/remonte"))
	link(t, "/usr", filepath.Join(guest, "u")) // dossier intermédiaire en lien absolu
	link(t, "boucle", filepath.Join(guest, "etc/boucle"))
	rt, err := Open(guest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rt.Close() }()
	for _, p := range []string{"/etc/os-release", "/etc/os-release-absolu", "/u/lib/os-release"} {
		if b, err := rt.ReadFile(p, 1<<10); err != nil || string(b) != "ID=debian\n" {
			t.Errorf("%s : %q %v", p, b, err)
		}
	}
	for _, p := range []string{"/etc/apt/apt.conf.d/50lien", "/etc/remonte"} {
		if b, err := rt.ReadFile(p, 1<<10); err == nil {
			t.Errorf("%s : fichier de l'hôte lu : %q", p, b)
		}
	}
	if _, err := rt.Stat("/etc/apt/apt.conf.d/50lien"); err == nil {
		t.Error("Stat : fichier de l'hôte vu")
	}
	if _, err := rt.ReadFile("/etc/boucle", 1<<10); !errors.Is(err, ErrLoop) || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("boucle : %v, attendu ErrLoop qui vaut aussi fs.ErrNotExist", err)
	}
	if _, err := rt.ReadFile("/etc/boucle", 1<<10); err == nil {
		t.Error("boucle de liens lue")
	}
	if l, err := rt.Readlink("/u/../etc/os-release-absolu"); err != nil || l != "/usr/lib/os-release" {
		t.Errorf("Readlink : %q %v", l, err)
	}
}

// Une FIFO, un périphérique ou un fichier démesuré ne bloquent ni ne gonflent le lecteur.
func TestOnlyBoundedRegularFiles(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "gros"), string(make([]byte, 2048)))
	if err := syscall.Mkfifo(filepath.Join(root, "etc/fifo"), 0o644); err != nil {
		if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(filepath.Join(root, "etc/fifo"), 0o644); err != nil {
			t.Skip("pas de FIFO ici :", err)
		}
	}
	link(t, "/etc/fifo", filepath.Join(root, "etc/postgresql/15/main/postgresql.conf"))
	// /dev/zero de l'hôte n'est pas sous la racine ; celui de la racine, s'il y en avait un,
	// serait refusé comme périphérique.
	link(t, "/dev/zero", filepath.Join(root, "etc/zero"))
	link(t, "/proc/self/root/etc/hostname", filepath.Join(root, "etc/magique"))
	rt, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rt.Close() }()
	if b, err := rt.ReadFile("/gros", 4096); err != nil || len(b) != 2048 {
		t.Fatalf("sous le plafond : %d, %v", len(b), err)
	}
	if _, err := rt.ReadFile("/gros", 1024); !errors.Is(err, ErrTooLarge) {
		t.Errorf("plafond dépassé : %v", err)
	}
	done := make(chan error, 2)
	go func() { _, err := rt.ReadFile("/etc/postgresql/15/main/postgresql.conf", 1024); done <- err }()
	go func() { _, err := rt.Open("/etc/fifo"); done <- err }()
	for range 2 {
		select {
		case err := <-done:
			if !errors.Is(err, ErrNotRegular) {
				t.Errorf("FIFO : %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("la FIFO bloque la lecture")
		}
	}
	for _, p := range []string{"/etc/zero", "/etc/magique"} {
		if _, err := rt.ReadFile(p, 1024); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s : %v", p, err)
		}
	}
	if _, err := rt.Open("/etc"); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("dossier ouvert comme un fichier : %v", err)
	}
}

// Un système de fichiers qui ne répond pas (FUSE de l'invité : O_NONBLOCK n'y vaut rien) ne
// retient pas le lecteur au-delà du délai ; la racine est ensuite tenue pour bloquée, sans
// nouvelle attente.
func TestStuckRoot(t *testing.T) {
	rt, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rt.Close() }()
	rt.timeout = 50 * time.Millisecond
	release := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	defer func() { close(release); wg.Wait() }()
	start := time.Now()
	_, err = call(rt, func() (int, error) { defer wg.Done(); <-release; return 0, nil })
	if !errors.Is(err, ErrStuck) || time.Since(start) > 2*time.Second {
		t.Fatalf("opération bloquée : %v après %s", err, time.Since(start))
	}
	if _, err := rt.Stat("/"); !errors.Is(err, ErrStuck) {
		t.Errorf("racine bloquée encore interrogée : %v", err)
	}
}
