package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
)

// settings repair met de côté des réglages illisibles, sans suivre de lien, puis les efface ;
// des réglages lisibles restent intacts.
func TestSettingsRepair(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(t.Context(), filepath.Join(dir, "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 21, 9, 30, 0, 0, time.Local)

	if err := st.SetMeta(t.Context(), settings.MetaKey, `{"alerts.dashboard_url":"https://a.fr"}`); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := settingsRepair(t.Context(), st, dir, now, &out); err != nil || !strings.Contains(out.String(), "rien à réparer") {
		t.Fatalf("réglages lisibles : %v %q", err, out.String())
	}
	if raw, _ := st.Meta(t.Context(), settings.MetaKey); raw == "" {
		t.Fatal("réglages lisibles effacés")
	}

	if err := st.SetMeta(t.Context(), settings.MetaKey, "{illisible"); err != nil {
		t.Fatal(err)
	}
	// L'utilisateur web, qui partage ce dossier, pose d'avance un lien sous le nom prévisible de
	// la copie, vers un fichier de root : la réparation (en root) ne doit pas écrire au travers.
	target := filepath.Join(t.TempDir(), "cron.d-x")
	if err := os.Symlink(target, filepath.Join(dir, "reglages-illisibles-20261221-093000.json")); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := settingsRepair(t.Context(), st, dir, now, &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatalf("la réparation a écrit au travers d'un lien : %v", err)
	}
	copies, _ := filepath.Glob(filepath.Join(dir, "reglages-illisibles-20261221-093000-*.json"))
	if len(copies) != 1 {
		t.Fatalf("copies : %v", copies)
	}
	backup := copies[0]
	if b, err := os.ReadFile(backup); err != nil || string(b) != "{illisible" {
		t.Fatalf("copie : %q %v", b, err)
	}
	if fi, err := os.Lstat(backup); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
		t.Errorf("copie : %v %v (attendu un fichier ordinaire en 0600)", fi.Mode(), err)
	}
	if raw, _ := st.Meta(t.Context(), settings.MetaKey); raw != "" {
		t.Errorf("réglages illisibles gardés : %q", raw)
	}
	if !strings.Contains(out.String(), backup) {
		t.Errorf("message sans la copie : %q", out.String())
	}
}
