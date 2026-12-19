package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/LightInn/argonis/internal/collector"
	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
)

func TestIsLoopback(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:8484": true, "[::1]:8484": true, "localhost:8484": true,
		":8484": false, "0.0.0.0:8484": false, "100.64.0.3:8484": false, "garbage": false,
	} {
		if got := isLoopback(addr); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
}

func TestLoadEnvFile(t *testing.T) {
	p := t.TempDir() + "/a.env"
	if err := os.WriteFile(p, []byte("# commentaire\nARGONIS_T1=un\nARGONIS_T2=\"deux\"\n\nARGONIS_T3=trois\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARGONIS_T3", "déjà")
	t.Setenv("ARGONIS_T1", "")
	if err := os.Unsetenv("ARGONIS_T1"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARGONIS_T2", "")
	if err := os.Unsetenv("ARGONIS_T2"); err != nil {
		t.Fatal(err)
	}
	loadEnvFile(p)
	if os.Getenv("ARGONIS_T1") != "un" || os.Getenv("ARGONIS_T2") != "deux" || os.Getenv("ARGONIS_T3") != "déjà" {
		t.Fatal(os.Getenv("ARGONIS_T1"), os.Getenv("ARGONIS_T2"), os.Getenv("ARGONIS_T3"))
	}
}

// Un dépôt connecté seulement par les réglages (dashboard, desktop, MCP) est retrouvé par
// « argonis bump », sans passer par ARGONIS_BUMP_REPOS.
func TestBumpApplyReadsEffectiveSettings(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARGONIS_DB", filepath.Join(dir, "a.db"))
	t.Setenv("ARGONIS_BUMP_DIR", filepath.Join(dir, "repos"))
	t.Setenv("ARGONIS_BUMP_REPOS", "")
	st, err := store.Open(context.Background(), filepath.Join(dir, "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := config.FromEnv()
	if _, err := settings.Save(context.Background(), st, cfg, settings.Change{Set: map[string]string{"connectors.repos": "infra=https://github.com/o/infra.git"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(dir, "repos", collector.SafeName("infra"))
	if got := repoDir(context.Background(), "infra"); got != want {
		t.Errorf("repoDir = %q, attendu %q", got, want)
	}
	// Un dépôt d'un groupe github:org/* : on retrouve son clone s'il existe.
	clone := filepath.Join(dir, "repos", collector.SafeName("calebasse"))
	if err := os.MkdirAll(clone, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := repoDir(context.Background(), "calebasse"); got != clone {
		t.Errorf("clone d'un groupe : %q", got)
	}
	if got := repoDir(context.Background(), "inconnu"); got != "inconnu" {
		t.Errorf("inconnu : %q", got)
	}
}

// argonis restart ne redémarre que les services installés, collecteur avant dashboard.
func TestMachineUnits(t *testing.T) {
	old := unitDir
	unitDir = t.TempDir()
	defer func() { unitDir = old }()
	if u := machineUnits(); len(u) != 0 {
		t.Fatalf("aucune unité installée : %v", u)
	}
	for _, u := range []string{"argonis-web.service", "argonis-collector.service"} {
		if err := os.WriteFile(filepath.Join(unitDir, u), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if u := machineUnits(); len(u) != 2 || u[0] != "argonis-collector.service" || u[1] != "argonis-web.service" {
		t.Fatalf("principal : %v", u)
	}
}
