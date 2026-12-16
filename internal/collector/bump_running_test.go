package collector

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/LightInn/argonis/internal/store"
)

func TestContainersRecheckWhenAnImageIsUpgraded(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	b := &Bumper{Store: st}
	runner := func(tag string) {
		if err := st.SyncTargets(ctx, "vps1", []store.Target{{ID: "vps1/container:runner", Kind: "container", Name: "runner", Image: "myoung34/github-runner:" + tag}}, ""); err != nil {
			t.Fatal(err)
		}
	}
	runner("2.338.0")
	if b.containersChanged(ctx) {
		t.Fatal("jamais vérifié : au passage régulier de s'en charger")
	}
	images, _ := st.RunningImages(ctx)
	_ = st.SetMeta(ctx, store.MetaRunningSig, imagesSig(images))
	if b.containersChanged(ctx) {
		t.Fatal("rien n'a changé depuis la vérification")
	}
	runner("2.339.0")
	if !b.containersChanged(ctx) {
		t.Fatal("l'image montée doit relancer la vérification des conteneurs")
	}
}
