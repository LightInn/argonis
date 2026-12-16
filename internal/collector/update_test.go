package collector

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// « Vérifier maintenant » dans le dashboard : la vérification part au tour suivant,
// sans attendre l'intervalle, et la demande est consommée.
func TestUpdateCheckRequestForcesCheck(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	calls := 0
	c := &Collector{Store: st, UpdateCheck: func(context.Context) (string, error) { calls++; return "v9.9.9", nil }}
	last := time.Now() // vérification toute récente : rien n'est dû
	c.updateTick(ctx, &last)
	if calls != 0 {
		t.Fatalf("vérification inattendue (%d)", calls)
	}
	if err := st.SetMeta(ctx, store.MetaUpdateCheckReq, "maintenant"); err != nil {
		t.Fatal(err)
	}
	c.updateTick(ctx, &last)
	if calls != 1 {
		t.Fatalf("la demande n'a pas déclenché de vérification (%d)", calls)
	}
	if v, _ := st.Meta(ctx, store.MetaUpdateCheckReq); v != "" {
		t.Fatalf("demande non consommée : %q", v)
	}
	c.updateTick(ctx, &last)
	if calls != 1 {
		t.Fatalf("vérification répétée sans demande (%d)", calls)
	}
}
