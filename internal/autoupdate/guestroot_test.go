package autoupdate

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// La racine d'un invité vue de l'hôte (/proc/<pid>/root) est à lui : une FIFO dans apt.conf.d ne
// suspend pas le collecteur, et un lien absolu vers un fichier de l'hôte ne le fait pas lire (à
// travers /proc/<pid>/root, le noyau le résoudrait depuis la racine de l'hôte).
func TestGuestRootTraps(t *testing.T) {
	host := t.TempDir()
	write(t, host, "hote/50unattended-upgrades", debianOrigins)
	write(t, host, "hote/20auto-upgrades", autoUpgrades)
	inst := filepath.Join(host, "invite")
	write(t, inst, "usr/bin/unattended-upgrade", "#!/usr/bin/python3\n")
	write(t, inst, "etc/apt/apt.conf.d/01vide", "")
	for _, f := range []string{"20auto-upgrades", "50unattended-upgrades"} {
		if err := os.Symlink(filepath.Join(host, "hote", f), filepath.Join(inst, "etc/apt/apt.conf.d", f)); err != nil {
			t.Fatal(err)
		}
	}
	if au := Read(inst, debPkgs); au == nil || au.Enabled || au.SecurityOnly {
		t.Errorf("réglages de l'hôte lus par un lien de l'invité : %+v", au)
	}

	t.Run("fifo", func(t *testing.T) {
		if err := syscall.Mkfifo(filepath.Join(inst, "etc/apt/apt.conf.d/99piege"), 0o644); err != nil {
			t.Skip("pas de FIFO ici :", err)
		}
		done := make(chan struct{})
		go func() { Read(inst, debPkgs); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("bloqué sur une FIFO")
		}
	})
	t.Run("zero", func(t *testing.T) {
		if err := os.Symlink("/dev/zero", filepath.Join(inst, "etc/apt/apt.conf.d/98zero")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/dev/zero", filepath.Join(inst, "etc/dnf")); err != nil {
			t.Fatal(err)
		}
		Read(inst, debPkgs) // rend la main, sans lire /dev/zero de l'hôte jusqu'à l'épuisement
	})
}
