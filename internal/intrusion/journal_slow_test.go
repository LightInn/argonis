package intrusion

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeSlowJournal met dans le PATH un journalctl qui compte ses appels dans calls puis fait body,
// et une racine de machine sous journald seul (pas d'auth.log), avec un fichier de journal.
func fakeSlowJournal(t *testing.T, body string) (root, calls string) {
	t.Helper()
	if strings.Contains(body, "sleep") {
		sleep, err := exec.LookPath("sleep")
		if err != nil {
			t.Skip("sleep introuvable")
		}
		body = strings.ReplaceAll(body, "sleep", sleep)
	}
	root, bin := t.TempDir(), t.TempDir()
	calls = filepath.Join(t.TempDir(), "calls")
	writeFile(t, filepath.Join(root, "var/log/journal/0123/system.journal"), "x", time.Now())
	script := "#!/bin/sh\necho x >> " + calls + "\n" + body + "\n"
	if err := os.WriteFile(filepath.Join(bin, "journalctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	return root, calls
}

func countCalls(t *testing.T, calls string) int {
	t.Helper()
	b, _ := os.ReadFile(calls)
	return strings.Count(string(b), "x\n")
}

// Le principal en pleine analyse : journalctl, à la priorité minimale, n'a pas fini à temps.
// Le contrôle le dit en clair (« lecture trop longue », la durée), sans « signal: killed » ni
// « n'est pas lisible d'ici » (il l'est), n'est pas relancé sans motif ni fichier par fichier
// (ce serait plus long encore), et le passage est à refaire bientôt.
func TestSSHLoginsJournalTooSlowSaysSo(t *testing.T) {
	root, calls := fakeSlowJournal(t, "exec sleep 30")
	old := JournalTimeout
	JournalTimeout = 300 * time.Millisecond
	t.Cleanup(func() { JournalTimeout = old })

	res := Run(context.Background(), []Check{CheckSSHLogins}, NewEnv(LocalReader{Root: root}, nil, nil), 0)
	why := res.Unreadable[checkSSHLogins]
	if why == "" || slices.Contains(res.Ran, checkSSHLogins) {
		t.Fatalf("le contrôle doit être impossible : %+v", res)
	}
	for _, bad := range []string{"signal", "killed", "n'est pas lisible"} {
		if strings.Contains(why, bad) {
			t.Errorf("motif %q : contient %q", why, bad)
		}
	}
	if !strings.Contains(why, "lecture trop longue : journalctl arrêté après 1 s") || !strings.Contains(why, "refait") {
		t.Errorf("motif sans la vraie cause : %q", why)
	}
	if !res.Retry {
		t.Error("le passage doit être à refaire bientôt")
	}
	if n := countCalls(t, calls); n != 1 {
		t.Errorf("journalctl lancé %d fois : un arrêt faute de temps ne se relance pas", n)
	}
}

// journalctl tué par le système (mémoire du service) : dit tel quel, à refaire, sans relance
// sans motif ni par fichier.
func TestSSHLoginsJournalKilledSaysSo(t *testing.T) {
	root, calls := fakeSlowJournal(t, "kill -9 $$")
	res := Run(context.Background(), []Check{CheckSSHLogins}, NewEnv(LocalReader{Root: root}, nil, nil), 0)
	why := res.Unreadable[checkSSHLogins]
	if !strings.Contains(why, "journalctl tué par le système après") || !strings.Contains(why, "mémoire") ||
		strings.Contains(why, "signal: killed") || strings.Contains(why, "n'est pas lisible") {
		t.Errorf("motif : %q", why)
	}
	if !res.Retry {
		t.Error("le passage doit être à refaire bientôt")
	}
	if n := countCalls(t, calls); n != 1 {
		t.Errorf("journalctl lancé %d fois", n)
	}
}

// Un journalctl qui refuse --grep (sans PCRE2) est toujours relancé sans motif, et une vraie
// erreur de lecture n'est pas « à refaire ».
func TestJournalRefusedGrepStillRetried(t *testing.T) {
	root, calls := fakeSlowJournal(t, `case "$*" in *--grep*) echo "Compiled without pattern matching support" >&2; exit 1;; esac`)
	_, err := LocalReader{Root: root}.Journal(context.Background(), JournalQuery{Units: []string{"ssh.service"}, Grep: "^Accepted ", Entries: 10}, 1<<20)
	if err != nil {
		t.Fatalf("relu sans motif : %v", err)
	}
	if n := countCalls(t, calls); n != 2 {
		t.Errorf("journalctl lancé %d fois, attendu 2 (avec puis sans motif)", n)
	}
	root, _ = fakeSlowJournal(t, `echo "Failed to open journal" >&2; exit 1`)
	_, err = LocalReader{Root: root}.Journal(context.Background(), JournalQuery{Units: []string{"ssh.service"}, Entries: 10}, 1<<20)
	if err == nil || errors.Is(err, ErrSlow) || !strings.Contains(err.Error(), "Failed to open journal") {
		t.Errorf("erreur : %v", err)
	}
}

// La lecture du journal attend que la machine soit calme (WaitQuiet), et s'arrête si le
// contexte l'est pendant l'attente.
func TestJournalWaitsQuiet(t *testing.T) {
	root, calls := fakeSlowJournal(t, "true")
	e := NewEnv(LocalReader{Root: root}, nil, nil)
	waited := 0
	e.WaitQuiet(func(context.Context) error { waited++; return nil })
	if _, err := e.Journal(context.Background(), JournalQuery{Units: []string{"ssh.service"}, Entries: 10}); err != nil {
		t.Fatal(err)
	}
	if waited != 1 || countCalls(t, calls) != 1 {
		t.Fatalf("attente %d, appels %d", waited, countCalls(t, calls))
	}
	e.WaitQuiet(func(context.Context) error { return context.Canceled })
	if _, err := e.Journal(context.Background(), JournalQuery{Units: []string{"ssh.service"}, Entries: 10}); !errors.Is(err, context.Canceled) || countCalls(t, calls) != 1 {
		t.Fatalf("arrêt pendant l'attente : %v, appels %d", err, countCalls(t, calls))
	}
}

func TestSecondsInWords(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0: "1 s", 300 * time.Millisecond: "1 s", 45 * time.Second: "45 s", 3 * time.Minute: "3 min", 90 * time.Second: "1 min 30 s",
	} {
		if got := seconds(d); got != want {
			t.Errorf("seconds(%s) = %q, attendu %q", d, got, want)
		}
	}
}

// La lecture de fichiers de journal (instances Incus) est bornée de même et dit la même cause.
func TestJournalFilesTooSlowSaysSo(t *testing.T) {
	root, calls := fakeSlowJournal(t, "exec sleep 30")
	old := JournalTimeout
	JournalTimeout = 300 * time.Millisecond
	t.Cleanup(func() { JournalTimeout = old })
	files, err := OpenJournalFiles(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { names(files) })
	_, err = JournalFiles(context.Background(), files, JournalQuery{Units: []string{"ssh.service"}, Grep: "^Accepted ", Entries: 10}, 1<<20)
	if !errors.Is(err, ErrSlow) || !strings.Contains(err.Error(), "lecture trop longue") || countCalls(t, calls) != 1 {
		t.Fatalf("erreur : %v, appels %d", err, countCalls(t, calls))
	}
}
