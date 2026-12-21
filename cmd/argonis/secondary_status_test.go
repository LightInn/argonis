package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Sans root, la configuration d'un secondaire enregistré est illisible : la commande doit le
// dire et demander sudo, jamais conseiller de refaire le setup (cela casserait la liaison).
func TestUnregisteredUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root lit tout")
	}
	dir := t.TempDir()
	env := filepath.Join(dir, "secondary.env")
	if err := os.WriteFile(env, []byte("ARGONIS_PRIMARY_URL=https://srv1.exemple.org:8485\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(env, 0); err != nil {
		t.Fatal(err)
	}
	msg := unregistered(env, "status", "lancez sudo argonis setup").Error()
	if !strings.Contains(msg, "lancez sudo argonis status") || strings.Contains(msg, "setup") || strings.Contains(msg, "non enregistré") {
		t.Fatalf("lecture refusée mal dite : %q", msg)
	}
	msg = unregistered(filepath.Join(dir, "absent.env"), "status", "lancez sudo argonis setup").Error()
	if !strings.Contains(msg, "non enregistré") || !strings.Contains(msg, "setup") {
		t.Fatalf("secondaire non enregistré mal dit : %q", msg)
	}
}
