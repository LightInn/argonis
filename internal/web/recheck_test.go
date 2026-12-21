package web

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// « Revérifier » : le bouton sur chaque geste, la demande déposée, puis la ligne dit « encore
// là » ou « corrigé ✓ ». Le cache des pages ne garde pas l'état d'avant.
func TestRecheckButtonAndStates(t *testing.T) {
	st, a := infisicalStore(t, nil)
	st.EnableReadCache(defaultCacheTTL, 4)
	srv, _ := New(st, "", "test")
	h := srv.Handler()
	ctx := context.Background()
	hx := map[string]string{"HX-Request": "true"}

	_, body, _ := get(t, h, "GET", "/correctifs", nil)
	if !strings.Contains(body, `hx-post="/actions/recheck"`) || !strings.Contains(body, `name="action" value="`+a.ID+`"`) {
		t.Fatalf("bouton « Revérifier » absent :\n%s", body)
	}
	form := url.Values{"action": {a.ID}}
	if w := post(t, h, "/actions/recheck", form, false); w.Code != 403 {
		t.Errorf("sans HX-Request : %d", w.Code)
	}
	w := post(t, h, "/actions/recheck", form, true)
	status := "/actions/recheck/status?action=" + url.QueryEscape(a.ID)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Revérification en cours") || !strings.Contains(w.Body.String(), `hx-get="`+status+`"`) {
		t.Fatalf("demande :\n%s", w.Body)
	}
	if _, body, _ = get(t, h, "GET", "/correctifs", nil); !strings.Contains(body, "Revérification en cours") {
		t.Fatalf("la page doit montrer la revérification en cours :\n%s", body)
	}

	// Le collecteur relit la cible ; rien n'a changé : encore là.
	ids, err := st.TakeTargetScans(ctx)
	if err != nil || len(ids) != 1 {
		t.Fatalf("cibles demandées : %v %v", ids, err)
	}
	if err := st.FinishRechecks(ctx, time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	if _, body, _ = get(t, h, "GET", status, hx); !strings.Contains(body, "Encore là") || strings.Contains(body, "every 3s") {
		t.Fatalf("encore là :\n%s", body)
	}
	if _, body, _ = get(t, h, "GET", "/correctifs", nil); !strings.Contains(body, "Encore là") {
		t.Fatalf("la page rechargée doit le dire aussi :\n%s", body)
	}

	// Corrigé : l'image est reconstruite, la faille disparaît et le geste quitte le plan. La ligne
	// encore affichée le dit, une fois le plan recalculé (en arrière-plan, avec le cache).
	if w := post(t, h, "/actions/recheck", form, true); !strings.Contains(w.Body.String(), "Revérification en cours") {
		t.Fatalf("seconde revérification :\n%s", w.Body)
	}
	if _, err := st.TakeTargetScans(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplacePackages(ctx, "image:inf", []store.Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.2"}}, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishRechecks(ctx, time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		_, body, _ = get(t, h, "GET", status, hx)
		if !strings.Contains(body, "Revérification en cours") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("toujours en cours :\n%s", body)
		}
	}
	if !strings.Contains(body, "Corrigé ✓") {
		t.Fatalf("corrigé :\n%s", body)
	}
	if _, body, _ = get(t, h, "GET", "/correctifs", nil); strings.Contains(body, a.ID) {
		t.Fatalf("le geste corrigé ne doit plus être listé :\n%s", body)
	}
	// Un geste qui n'est plus au plan ne se revérifie pas : la raison, rien de déposé.
	if w := post(t, h, "/actions/recheck", form, true); !strings.Contains(w.Body.String(), "introuvable") {
		t.Fatalf("geste disparu :\n%s", w.Body)
	}
	if ids, _ := st.TakeTargetScans(ctx); len(ids) != 0 {
		t.Fatalf("demande déposée pour un geste disparu : %v", ids)
	}
}
