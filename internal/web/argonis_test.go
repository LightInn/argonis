package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/update"
)

// Argonis en retard sur la machine : une ligne d'entretien sur À faire et sur l'Aperçu, avec ce
// que la version apporte, jamais urgente.
func TestArgonisBehindGesture(t *testing.T) {
	ctx := context.Background()
	st := seed(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.TouchNode(ctx, "vps1", store.RolePrimary, "v0.14.0", time.Hour, ""))
	must(st.SyncTargets(ctx, "vps1", []store.Target{{ID: "vps1/host", Kind: store.KindHost, Name: "vps1", Node: "vps1", Source: "host:vps1", State: "running"}}, ""))
	must(st.SetMeta(ctx, store.MetaUpdateLatest, "v0.16.0"))
	must(st.SetArgonisReleases(ctx, []update.Published{
		{Tag: "v0.16.0", Date: time.Now().Add(-72 * time.Hour).Format(time.RFC3339), Headline: "Une base ouverte sur Internet alerte enfin"},
		{Tag: "v0.15.0", Headline: "Décider d'un geste entier"},
		{Tag: "v0.14.0"},
	}, true))
	must(st.NoteArgonisSelf(ctx, store.ArgonisSelf{Version: "v0.14.0"}, time.Now().Add(-72*time.Hour)))
	srv, err := New(st, "", "v0.14.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	const title = "Argonis a 2 versions de retard sur vps1 : une base ouverte sur Internet alerte enfin, et plus"
	_, body, _ := get(t, h, "GET", "/correctifs", nil)
	if !strings.Contains(body, title) || !strings.Contains(body, "Argonis à mettre à jour") || !strings.Contains(body, "version d&#39;Argonis") {
		t.Errorf("À faire : geste absent ou mal dit")
	}
	if _, body, _ = get(t, h, "GET", "/", nil); !strings.Contains(body, title) {
		t.Errorf("Aperçu : geste absent")
	}
}
