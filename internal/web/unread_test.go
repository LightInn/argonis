package web

import (
	"context"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Rien à corriger, mais une image jamais lue : l'Aperçu ne dit pas « rien à faire », il compte
// la cible non lue à côté du verdict et mène au geste qui dit pourquoi.
func TestOverviewSaysUnread(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:ok", []store.Pkg{{Ecosystem: "npm", Name: "left-pad", Version: "1.3.0"}}, ""))
	must(st.SyncTargets(ctx, "vps1", []store.Target{
		{ID: "vps1/ok", Kind: store.KindContainer, Name: "ok", Image: "nginx:1.27", Source: "image:ok", State: "running"},
	}, ""))
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	_, b, _ := get(t, h, "GET", "/", nil)
	if !strings.Contains(b, "Rien à faire") || strings.Contains(b, "non lue") {
		t.Fatalf("tout est lu : verdict calme attendu")
	}

	must(st.ReplacePackages(ctx, "image:prive", nil, "accès refusé par le registre : refus d'accès de harbor.exemple.fr"))
	must(st.SyncTargets(ctx, "vps1", []store.Target{
		{ID: "vps1/ok", Kind: store.KindContainer, Name: "ok", Image: "nginx:1.27", Source: "image:ok", State: "running"},
		{ID: "vps1/prive", Kind: store.KindContainer, Name: "prive", Image: "harbor.exemple.fr/moi/app:1", Source: "image:prive", State: "running"},
	}, ""))
	_, b, _ = get(t, h, "GET", "/", nil)
	if strings.Contains(b, "Rien à faire") || !strings.Contains(b, "dans ce qui a été lu") {
		t.Error("une cible non lue : jamais « rien à faire »")
	}
	if !strings.Contains(b, `class="hero-unread"`) || !strings.Contains(b, "1 cible non lue") || !strings.Contains(b, `href="/correctifs?kind=unread"`) {
		t.Errorf("la cible non lue est dite à côté du verdict")
	}
	_, b, _ = get(t, h, "GET", "/correctifs?kind=unread", nil)
	if !strings.Contains(b, "1 image de harbor.exemple.fr non analysée : accès refusé") || !strings.Contains(b, "cibles non lues") {
		t.Errorf("À faire, filtré sur la couverture : le geste manque")
	}
}
