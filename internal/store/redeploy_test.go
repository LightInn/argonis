package store_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Un geste d'image ou de reconstruction porte les ressources Coolify de ses cibles ; la
// demande n'est acceptée que pour l'une d'elles, une à la fois, et reste au journal.
func TestRedeployRequest(t *testing.T) {
	ctx := context.Background()
	st, a := storetest.CoolifyApp(t)
	if !slices.Equal(a.CoolifyResources, []store.ActionCoolify{{UUID: "app123", Name: "blog", Kind: "application"}}) {
		t.Fatalf("ressources Coolify du geste %s : %+v", a.Kind, a.CoolifyResources)
	}
	if store.ActionKind(a.ID) != a.Kind {
		t.Errorf("ActionKind(%q) = %q", a.ID, store.ActionKind(a.ID))
	}

	if _, err := st.RequestRedeploy(ctx, a.ID, "autre", "passkey « portable »"); !errors.Is(err, store.ErrRedeployNotFound) {
		t.Errorf("ressource d'un autre geste : %v", err)
	}
	if _, err := st.RequestRedeploy(ctx, "image|inconnu", "app123", "x"); !errors.Is(err, store.ErrRedeployNotFound) {
		t.Errorf("geste inconnu : %v", err)
	}
	d, err := st.RequestRedeploy(ctx, a.ID, "app123", "passkey « portable » depuis 192.0.2.10")
	if err != nil || d.State != store.RedeployPending || d.Name != "blog" || d.Rebuild != (a.Kind == store.ActRebuild) {
		t.Fatalf("demande : %+v %v", d, err)
	}
	if sig, _ := st.Meta(ctx, store.MetaRedeployRequest); sig == "" {
		t.Error("le signal pour le collecteur manque")
	}
	if _, err := st.RequestRedeploy(ctx, a.ID, "app123", "x"); !errors.Is(err, store.ErrRedeployBusy) {
		t.Errorf("seconde demande pendant la première : %v", err)
	}

	d.State, d.Message = store.RedeployOK, "Redéployé par Coolify."
	if err := st.SetRedeploy(ctx, d); err != nil {
		t.Fatal(err)
	}
	last, ok, err := st.LastRedeploy(ctx, "app123")
	if err != nil || !ok || last.State != store.RedeployOK || last.Who != "passkey « portable » depuis 192.0.2.10" || last.ActionTitle != a.Title {
		t.Errorf("dernière demande : %+v %v", last, err)
	}
	if _, err := st.RequestRedeploy(ctx, a.ID, "app123", "mot de passe"); err != nil {
		t.Errorf("après la fin de la première : %v", err)
	}
	if log, _ := st.Redeploys(ctx, 10); len(log) != 2 || log[0].Who != "mot de passe" {
		t.Errorf("journal : %+v", log)
	}
	// Une demande que le collecteur n'a jamais prise expire : elle ne bloque plus, et ne partira pas.
	if err := st.AgeRedeploys(ctx, store.RedeployExpire+time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RequestRedeploy(ctx, a.ID, "app123", "mot de passe"); err != nil {
		t.Errorf("après expiration de la précédente : %v", err)
	}
	if log, _ := st.Redeploys(ctx, 10); len(log) != 3 || log[1].State != store.RedeployError || log[1].Message != store.RedeployExpired {
		t.Errorf("demande expirée : %+v", log)
	}
	if res, ok, err := st.CoolifyResource(ctx, "app123"); err != nil || !ok || res.Name != "blog" {
		t.Errorf("ressource : %+v %v %v", res, ok, err)
	}
}
