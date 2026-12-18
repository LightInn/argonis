package collector

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// « Vérifier maintenant » dans le dashboard : la vérification part au tour suivant,
// sans attendre l'intervalle, et la demande est consommée.
func TestUpdateCheckRequestForcesCheck(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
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

// Une analyse peut durer des minutes : la demande de mise à jour du dashboard ne doit pas
// attendre qu'elle finisse. Elle est surveillée à part, hors de la boucle des analyses.
func TestUpdateRequestIsTakenWhileAScanRuns(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st := storetest.Open(t)
	started := make(chan struct{}, 1)
	c := &Collector{Store: st, UpdateStart: func(context.Context) error { started <- struct{}{}; return nil }}
	go c.watchUpdateRequests(ctx, 10*time.Millisecond)
	if err := st.SetMeta(ctx, store.MetaUpdateRequest, "maintenant"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("la demande de mise à jour n'a pas été prise")
	}
	if v, _ := st.Meta(ctx, store.MetaUpdateRequest); v != "" {
		t.Fatalf("demande non consommée : %q", v)
	}
}

// Si le lancement échoue, l'échec est visible : l'écran ne reste pas sur « en cours ».
func TestUpdateRequestFailureIsReported(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	c := &Collector{Store: st, UpdateStart: func(context.Context) error { return errors.New("systemd-run: absent") }}
	_ = st.StartUpdate(ctx, "")
	_ = st.SetMeta(ctx, store.MetaUpdateRequest, "x")
	c.takeUpdateRequest(ctx)
	if s, m := st.UpdateState(ctx); s != "error" || !strings.Contains(m, "systemd-run") {
		t.Fatalf("état %q message %q", s, m)
	}
}

// Le redémarrage demandé depuis le dashboard est lancé par le collecteur, hors de la
// boucle des analyses, et la demande est consommée.
func TestRestartRequestIsTaken(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st := storetest.Open(t)
	started := make(chan struct{}, 1)
	c := &Collector{Store: st, RestartStart: func(context.Context) error { started <- struct{}{}; return nil }}
	go c.watchUpdateRequests(ctx, 10*time.Millisecond)
	if err := st.SetMeta(ctx, store.MetaRestartRequest, "maintenant"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("la demande de redémarrage n'a pas été prise")
	}
	if v, _ := st.Meta(ctx, store.MetaRestartRequest); v != "" {
		t.Fatalf("demande non consommée : %q", v)
	}
}
