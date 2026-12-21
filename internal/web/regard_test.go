package web

import (
	"context"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Failles s'ouvre sur ce qui mérite un regard, le registre replié dessous ; un filtre montre
// la liste telle quelle.
func TestFaillesFocus(t *testing.T) {
	srv, err := New(seed(t), "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	_, body, _ := get(t, h, "GET", "/failles", nil)
	for _, want := range []string{"À regarder d'abord", "Toutes ont un correctif publié.", "data-registry", "Afficher les 1 ligne", "GHSA-aaaa-bbbb-cccc"} {
		if !strings.Contains(body, want) {
			t.Errorf("/failles sans %q", want)
		}
	}
	// Tout est nouveau (installation de moins d'une semaine) : la carte ne trierait rien.
	if strings.Contains(body, "nouvelle cette semaine") {
		t.Error("la carte des nouvelles vaut le total : elle doit se taire")
	}
	if _, body, _ = get(t, h, "GET", "/failles?severity=critical", nil); strings.Contains(body, "À regarder d'abord") || strings.Contains(body, "data-registry") {
		t.Error("avec un filtre, la liste doit se montrer telle quelle")
	}
}

// La fiche d'une faille porte son CVE en titre, dit si l'on est concerné et mène au geste.
func TestVulnVerdict(t *testing.T) {
	srv, err := New(seed(t), "", "test")
	if err != nil {
		t.Fatal(err)
	}
	_, body, _ := get(t, srv.Handler(), "GET", "/vulns/GHSA-aaaa-bbbb-cccc", nil)
	for _, want := range []string{`<h1 class="mono">CVE-2026-1111</h1>`, "aussi <code>GHSA-aaaa-bbbb-cccc</code>", "Vous concerne</b> sur 1 cible", `href="/correctifs#`} {
		if !strings.Contains(body, want) {
			t.Errorf("fiche sans %q", want)
		}
	}
}

// « Corrigée par » ne cite que les gestes qui corrigent, même si le plan met une atténuation
// urgente en tête ; l'atténuation ne se dit qu'à défaut.
func TestVerdictGestesSkipMitigation(t *testing.T) {
	mit := store.Action{
		ID: "mit", Kind: store.ActMitigate, Title: "Réduire l'exposition d'app-010 en attendant un correctif",
		Vulns: []string{"CVE-1"}, Targets: []store.ActionTarget{{ID: "a"}, {ID: "b"}},
	}
	fix := store.Action{ID: "fix", Kind: store.ActDeps, Title: "Mettre à jour les dépendances npm d'app", Project: "Projet 2", Vulns: []string{"CVE-1"}}
	var v vulnVerdict
	v.gestes([]store.Action{mit, fix}, "CVE-1")
	if len(v.Gestes) != 1 || v.Gestes[0].ID != "fix" || v.Gestes[0].Label != "Mettre à jour les dépendances npm d'app (Projet 2)" || v.Mitigate != nil {
		t.Fatalf("correctifs d'abord, sans l'atténuation : %+v", v)
	}
	// Fermer une base à Internet ne corrige rien non plus.
	v = vulnVerdict{}
	v.gestes([]store.Action{{ID: "exp", Kind: store.ActExpose, Title: "Fermer PostgreSQL à Internet sur db2", Vulns: []string{"CVE-1"}}, fix}, "CVE-1")
	if len(v.Gestes) != 1 || v.Gestes[0].ID != "fix" {
		t.Fatalf("« Fermer … à Internet » cité comme correctif : %+v", v)
	}
	v = vulnVerdict{}
	v.gestes([]store.Action{mit}, "CVE-1")
	if len(v.Gestes) != 0 || v.Mitigate == nil || v.Shielded != 2 || v.Mitigate.Label != mit.Title {
		t.Fatalf("à défaut, l'atténuation, sans répéter la cible : %+v", v)
	}
}

// Un geste qui ne corrige aucune faille (fermer une base à Internet) dit ce qu'il fait, pas
// « 0 corrigée » ni « N failles, N après ».
func TestGestureWithoutFixSaysWhatItDoes(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "host:db2", []store.Pkg{{Ecosystem: "Debian:12", Name: "bash", Version: "5.2"}}, ""))
	must(st.SyncTargets(ctx, "db2", []store.Target{{ID: "db2/host", Kind: store.KindHost, Name: "db2", Source: "host:db2"}}, ""))
	must(st.ReplaceServices(ctx, "db2/host", []report.Service{
		{Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15", Ecosystem: "Debian:12", State: "running", Listen: []string{"0.0.0.0:5432"}},
	}))
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	_, body, _ := get(t, srv.Handler(), "GET", "/correctifs", nil)
	if !strings.Contains(body, "Fermer PostgreSQL à Internet") || !strings.Contains(body, "accès à fermer") {
		t.Fatalf("geste de la base ouverte sans « accès à fermer » :\n%s", body)
	}
	if strings.Contains(body, "0 corrigée") || strings.Contains(body, ", 0 après") {
		t.Error("un geste qui ne corrige rien ne dit pas « 0 corrigée »")
	}
}
