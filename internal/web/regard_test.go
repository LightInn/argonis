package web

import (
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/store"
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
	// Fermer une base à Internet (store.ActExpose, branche des services) ne corrige rien non plus.
	v = vulnVerdict{}
	v.gestes([]store.Action{{ID: "exp", Kind: "expose", Title: "Fermer PostgreSQL à Internet sur db2", Vulns: []string{"CVE-1"}}, fix}, "CVE-1")
	if len(v.Gestes) != 1 || v.Gestes[0].ID != "fix" {
		t.Fatalf("« Fermer … à Internet » cité comme correctif : %+v", v)
	}
	v = vulnVerdict{}
	v.gestes([]store.Action{mit}, "CVE-1")
	if len(v.Gestes) != 0 || v.Mitigate == nil || v.Shielded != 2 || v.Mitigate.Label != mit.Title {
		t.Fatalf("à défaut, l'atténuation, sans répéter la cible : %+v", v)
	}
}
