package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/LightInn/argonis/internal/config"
)

// ARGONIS_K3S : auto prend le nœud s'il est lisible et se tait sinon, true l'exige, false l'ignore.
func TestLocalK3sModes(t *testing.T) {
	empty := t.TempDir()
	broken := t.TempDir()
	p := filepath.Join(broken, "etc/rancher/k3s/k3s.yaml")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("clusters: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		root, mode string
		wantErr    bool
	}{
		{empty, "auto", false},
		{empty, "true", true},
		{broken, "auto", false}, // détecté mais illisible : avertissement, pas d'arrêt
		{broken, "true", true},
		{broken, "false", false},
	}
	for _, c := range cases {
		k, ok, err := localK3s(config.Config{HostRoot: c.root, K3s: c.mode})
		if (err != nil) != c.wantErr || ok || k != nil {
			t.Errorf("%s %s : ok=%v err=%v", filepath.Base(c.root), c.mode, ok, err)
		}
	}
}
