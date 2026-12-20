package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
)

func saveOn(t *testing.T, db string, set map[string]string) {
	t.Helper()
	t.Setenv("ARGONIS_DB", db)
	st, err := store.Open(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	cfg, _ := config.FromEnv()
	if _, err := settings.Save(context.Background(), st, cfg, settings.Change{Set: set}); err != nil {
		t.Fatal(err)
	}
}

func loadFrom(t *testing.T, db string) settings.Values {
	t.Helper()
	st, err := store.Open(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	v, _ := settings.Load(context.Background(), st)
	return v
}

// Un second serveur à l'identique : export avec les secrets chiffrés, clé affichée une fois,
// import avec cette clé.
func TestSettingsBackupToASecondServer(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	first, second := filepath.Join(dir, "a.db"), filepath.Join(dir, "b.db")
	saveOn(t, first, map[string]string{"alerts.min": "haute", "connectors.github_token": "ghp_SECRET", "alerts.dashboard_url": "https://a.exemple.fr"})

	t.Setenv("ARGONIS_DB", first)
	file := filepath.Join(dir, "reglages.json")
	var stdout, stderr bytes.Buffer
	if err := settingsExport(ctx, []string{"--secrets", "--output", file}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(file)
	if strings.Contains(string(raw), "ghp_SECRET") {
		t.Fatal("secret en clair dans la sauvegarde")
	}
	if fi, _ := os.Stat(file); fi.Mode().Perm() != 0o600 {
		t.Errorf("droits %v", fi.Mode().Perm())
	}
	key := regexp.MustCompile(`AGE-SECRET-KEY-[0-9A-Z-]+`).FindString(stderr.String())
	if key == "" {
		t.Fatalf("clé non affichée : %s", stderr.String())
	}

	saveOn(t, second, map[string]string{"scan.interval": "6h"})
	t.Setenv("ARGONIS_DB", second)

	// Sans la clé : réglages restaurés, secrets laissés de côté et dits.
	var out bytes.Buffer
	if err := settingsImport(ctx, []string{"--dry-run", file}, nil, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Simulation") || !strings.Contains(out.String(), "Secrets chiffrés non lus") || loadFrom(t, second)["alerts.min"] != "" {
		t.Fatalf("simulation : %s", out.String())
	}

	t.Setenv(envSettingsKey, key)
	out.Reset()
	if err := settingsImport(ctx, []string{file}, nil, &out); err != nil {
		t.Fatal(err)
	}
	v := loadFrom(t, second)
	if v["alerts.min"] != "haute" || v["connectors.github_token"] != "ghp_SECRET" || v["scan.interval"] != "" {
		t.Fatalf("restauré : %v\n%s", v, out.String())
	}
	if !strings.Contains(out.String(), "Réglages restaurés : 3, dont 1 secret.") || !strings.Contains(out.String(), "scan.interval") {
		t.Errorf("%s", out.String())
	}
}

// --recipient : une clé hybride ou X25519 est acceptée, autre chose refusé avec l'attendu.
func TestExportRecipients(t *testing.T) {
	pq, _ := age.GenerateHybridIdentity()
	classic, _ := age.GenerateX25519Identity() //nolint:staticcheck // SA1019 : les clés age1… restent acceptées
	rcpts, key, err := exportRecipients([]string{pq.Recipient().String(), " " + classic.Recipient().String()}, false)
	if err != nil || len(rcpts) != 2 || key != nil {
		t.Fatalf("%v %v %v", rcpts, key, err)
	}
	if _, _, err := exportRecipients([]string{"ssh-ed25519 AAAA"}, false); err == nil || !strings.Contains(err.Error(), "age1") {
		t.Errorf("%v", err)
	}
	if rcpts, key, err := exportRecipients(nil, true); err != nil || len(rcpts) != 1 || !strings.HasPrefix(key.String(), "AGE-SECRET-KEY-") {
		t.Errorf("%v %v", rcpts, err)
	}
}
