package intrusion

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, p, content string, mod time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, mod, mod); err != nil {
		t.Fatal(err)
	}
}

func names(fs []*os.File) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Name())
		_ = f.Close()
	}
	return out
}

// Seuls les fichiers du journal système sont ouverts, les plus récents d'abord, au plus
// maxJournalFiles, et jamais à travers un lien.
func TestOpenJournalFiles(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "var/log/journal/0123456789abcdef")
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	writeFile(t, dir+"/system.journal", "actif", t0.Add(10*time.Hour))
	for i := range 5 {
		writeFile(t, dir+"/system@0000-"+string(rune('a'+i))+".journal", "archive", t0.Add(time.Duration(i)*time.Hour))
	}
	writeFile(t, dir+"/user-1000.journal", "utilisateur", t0.Add(20*time.Hour))
	writeFile(t, filepath.Join(root, "ailleurs/system.journal"), "hôte", t0.Add(30*time.Hour))
	if err := os.Symlink(filepath.Join(root, "ailleurs/system.journal"), dir+"/system@lien.journal"); err != nil {
		t.Fatal(err)
	}
	fs, err := OpenJournalFiles(root)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(names(fs), ",")
	if got != "system.journal,system@0000-e.journal,system@0000-d.journal,system@0000-c.journal" {
		t.Fatalf("fichiers ouverts : %s", got)
	}
}

// Un lien posé dans la machine (var/log/journal → le journal de l'hôte) est refusé : on ne lit
// jamais les journaux de l'hôte en les attribuant à l'instance.
func TestOpenJournalFilesRefusesLinks(t *testing.T) {
	host := t.TempDir()
	writeFile(t, filepath.Join(host, "id/system.journal"), "hôte", time.Now())
	for _, link := range []string{"var", "var/log", "var/log/journal"} {
		root := t.TempDir()
		target := filepath.Join(root, link)
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(host, target); err != nil {
			t.Fatal(err)
		}
		if fs, err := OpenJournalFiles(root); err == nil {
			t.Errorf("lien %s suivi : %v", link, names(fs))
		}
	}
	if _, err := OpenJournalFiles(t.TempDir()); !errors.Is(err, ErrNotExist) {
		t.Errorf("sans journal : %v", err)
	}
}

func TestReasonIsOneReadableLine(t *testing.T) {
	err := fmt.Errorf("pas de journal : machine virtuelle : %w : %w : %w", errors.New("journalctl : Failed to open\n  files"), ErrUnsupported, ErrUnreadable)
	got := Reason(err)
	if got != "pas de journal : machine virtuelle : journalctl : Failed to open files" {
		t.Errorf("%q", got)
	}
}
