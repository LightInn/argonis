package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFreshness(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	if got := freshness(time.Time{}, now); !strings.Contains(got, "aucune analyse réussie") {
		t.Errorf("jamais analysée : %q", got)
	}
	if got := freshness(now.Add(-time.Hour), now); strings.Contains(got, "attention") || !strings.Contains(got, "dernière analyse réussie") {
		t.Errorf("récente : %q", got)
	}
	if got := freshness(now.AddDate(0, 0, -21), now); !strings.Contains(got, "attention") || !strings.Contains(got, "il y a 21 jours") {
		t.Errorf("ancienne : %q", got)
	}
}

func TestOpenExportStoreErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := openExportStore(t.Context(), filepath.Join(dir, "absente.db")); err == nil || !strings.Contains(err.Error(), "n'est pas le principal") {
		t.Errorf("base absente : %v", err)
	}
	if os.Geteuid() == 0 {
		t.Skip("root lit tout : pas d'erreur de droits à provoquer")
	}
	locked := filepath.Join(dir, "verrou")
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(locked, "argonis.db"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	if _, err := openExportStore(t.Context(), filepath.Join(locked, "argonis.db")); err == nil || !strings.Contains(err.Error(), "droits insuffisants") {
		t.Errorf("droits manquants : %v", err)
	}
}

func TestParseExport(t *testing.T) {
	x, err := parseExport([]string{"--format", "md", "--dossier", "client-a", "--etiquette", "env:prod"})
	if err != nil || x.format != "md" || x.folder != "client-a" || x.label != "env:prod" {
		t.Fatalf("%+v %v", x, err)
	}
	if x, err = parseExport([]string{"--sep", ";"}); err != nil || x.format != "csv" || x.sep != ';' {
		t.Fatalf("%+v %v", x, err)
	}
	for _, bad := range [][]string{{"--format", "pdf"}, {"inattendu"}, {"--sep", "::"}} {
		if _, err := parseExport(bad); err == nil {
			t.Errorf("%v accepté", bad)
		}
	}
}
