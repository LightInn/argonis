package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/collector"
	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/setup"
	"github.com/LightInn/argonis/internal/store"
)

// Tour 7 : une source qui change (k3s installé après Argonis, Coolify relié, mode changé par
// setup puis redémarrage) lance une analyse sans attendre son heure. La première vérification
// d'une base ne fait que noter la clé : l'installation analyse déjà d'elle-même.
func TestWatchSourcesRequestsScan(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	root := t.TempDir()
	base := config.Config{HostRoot: root, Docker: "auto", K3s: "auto", Incus: "auto", IncusSocket: filepath.Join(root, "incus.socket")}
	r := &settingsReloader{base: base, cfg: base, st: st, c: &collector.Collector{}}
	pending := func() bool {
		t.Helper()
		p, err := st.PendingScanRequest(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = st.TakeScanRequests(ctx)
		return p
	}

	r.watchSources(ctx)
	if pending() {
		t.Fatal("première vérification : aucune analyse de plus")
	}
	r.watchSources(ctx)
	if pending() {
		t.Fatal("rien n'a changé : aucune analyse")
	}
	// k3s installé : son kubeconfig apparaît.
	kc := filepath.Join(root, "etc/rancher/k3s/k3s.yaml")
	if err := os.MkdirAll(filepath.Dir(kc), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kc, []byte("clusters: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.watchSources(ctx)
	if !pending() {
		t.Error("nœud k3s apparu : analyse attendue")
	}
	key, _ := st.Meta(ctx, store.MetaSourcesKey)
	if !strings.Contains(key, "k3s=auto:true") {
		t.Errorf("clé gardée : %q", key)
	}
	// Un redémarrage (nouveau processus) après un changement de mode le voit aussi.
	r2 := &settingsReloader{base: base, cfg: base, st: st, c: &collector.Collector{}}
	r2.base.K3s = "false"
	r2.watchSources(ctx)
	if !pending() {
		t.Error("mode changé puis redémarrage : analyse attendue")
	}
}

// Le setup qui repasse Docker en auto, ou relie Coolify, change les sources lues ; garder la
// configuration ou répondre « non » ne change rien.
func TestSetupSourcesChanged(t *testing.T) {
	running := setup.Detected{Docker: true, Current: map[string]string{"ARGONIS_DOCKER": "false"}}
	cases := []struct {
		name string
		p    setup.Plan
		d    setup.Detected
		want bool
	}{
		{"false repassé en auto, Docker là", setup.Plan{Keep: true, Docker: "auto", DockerSet: true}, running, true},
		{"« non »", setup.Plan{Keep: true, Docker: "false", DockerSet: true}, running, false},
		{"auto sans Docker", setup.Plan{Keep: true, Docker: "auto"}, setup.Detected{Current: map[string]string{"ARGONIS_DOCKER": "false"}}, false},
		{"true devenu auto", setup.Plan{Docker: "auto"}, setup.Detected{Docker: true, Current: map[string]string{"ARGONIS_DOCKER": "true"}}, false},
		{"Coolify relié", setup.Plan{Docker: "auto", CoolifyURL: "http://127.0.0.1:8000"}, setup.Detected{Current: map[string]string{"ARGONIS_DOCKER": "auto"}}, true},
	}
	for _, c := range cases {
		if got := sourcesChanged(c.p, c.d); got != c.want {
			t.Errorf("%s : %v, attendu %v", c.name, got, c.want)
		}
	}
}
