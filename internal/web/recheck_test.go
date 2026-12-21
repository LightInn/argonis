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

	body := getGestes(t, h, "/correctifs")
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
	if body = getGestes(t, h, "/correctifs"); !strings.Contains(body, "Revérification en cours") {
		t.Fatalf("la page doit montrer la revérification en cours :\n%s", body)
	}

	// Le collecteur relit la cible ; rien n'a changé : encore là.
	ids, err := st.TakeTargetScans(ctx)
	if err != nil || len(ids) != 1 {
		t.Fatalf("cibles demandées : %v %v", ids, err)
	}
	if err := st.FinishRechecks(ctx, time.Now(), store.RecheckEnd{}); err != nil {
		t.Fatal(err)
	}
	if _, body, _ = get(t, h, "GET", status, hx); !strings.Contains(body, "Encore là") || strings.Contains(body, "every 3s") {
		t.Fatalf("encore là :\n%s", body)
	}
	if body = getGestes(t, h, "/correctifs"); !strings.Contains(body, "Encore là") {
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
	if err := st.FinishRechecks(ctx, time.Now(), store.RecheckEnd{}); err != nil {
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

// QA v0.15.0 : la machine du geste n'a pas pu être relue, et le geste a quitté le plan
// (secondaire muet, cible disparue…). La ligne dit ce qui n'a pas été relu, jamais « Corrigé ».
func TestRecheckUnreadNeverConcludes(t *testing.T) {
	st, a := infisicalStore(t, nil)
	srv, _ := New(st, "", "test")
	h := srv.Handler()
	ctx := context.Background()
	hx := map[string]string{"HX-Request": "true"}
	if w := post(t, h, "/actions/recheck", url.Values{"action": {a.ID}}, true); w.Code != 200 {
		t.Fatalf("demande : %d\n%s", w.Code, w.Body)
	}
	if _, err := st.TakeTargetScans(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.RecheckUnread(ctx, map[string]string{a.Targets[0].ID: "node2 n'a pas répondu"}); err != nil {
		t.Fatal(err)
	}
	// La faille disparaît du plan (par une autre voie) : sans relecture, rien ne le confirme.
	if err := st.ReplacePackages(ctx, "image:inf", nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishRechecks(ctx, time.Now(), store.RecheckEnd{}); err != nil {
		t.Fatal(err)
	}
	_, body, _ := get(t, h, "GET", "/actions/recheck/status?action="+url.QueryEscape(a.ID), hx)
	if !strings.Contains(body, "Non revérifié") || !strings.Contains(body, "node2 n&#39;a pas répondu : non revérifié") ||
		strings.Contains(body, "Corrigé") || strings.Contains(body, "Encore là") {
		t.Fatalf("revérification sans relecture :\n%s", body)
	}
}

// Vue d'une revérification partielle : on ne conclut que sur les cibles relues.
func TestRecheckViewPartial(t *testing.T) {
	done := time.Now()
	r := store.Recheck{
		ActionID: "g", Vulns: []string{"CVE-1", "CVE-2"}, RequestedAt: done, DoneAt: done,
		Targets: []store.RecheckTarget{{ID: "p/host", Node: "p", Name: "principal"}, {ID: "n2/host", Node: "n2", Name: "node2", Secondary: true}},
		Unread:  map[string]string{"n2/host": "node2 n'a pas répondu"},
	}
	// Le geste s'applique encore à la cible relue : encore là, sur elle.
	a := &store.Action{Targets: []store.ActionTarget{{ID: "p/host", Name: "principal"}, {ID: "n2/host", Name: "node2"}}}
	v := newRecheckView("g", r, true, a, true)
	if v.State != recheckStill || v.StillOn != "principal" || len(v.Unread) != 1 || v.Unread[0] != "node2 n'a pas répondu" {
		t.Fatalf("encore là sur la cible relue : %+v", v)
	}
	// Il ne s'applique plus qu'à la cible non relue : rien n'est conclu (ni corrigé, ni encore là).
	a = &store.Action{Targets: []store.ActionTarget{{ID: "n2/host", Name: "node2"}}}
	if v := newRecheckView("g", r, true, a, true); v.State != recheckUnread {
		t.Fatalf("seule la cible non relue porte le geste : %+v", v)
	}
	// Le geste a quitté le plan, mais une cible n'a pas été relue : pas de « Corrigé ».
	if v := newRecheckView("g", r, true, nil, true); v.State != recheckUnread {
		t.Fatalf("geste disparu, une cible non relue : %+v", v)
	}
	// Toutes relues, geste disparu : corrigé.
	r.Unread = nil
	if v := newRecheckView("g", r, true, nil, true); v.State != recheckFixed || v.Total != 2 {
		t.Fatalf("toutes relues : %+v", v)
	}
}
