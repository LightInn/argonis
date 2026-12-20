package web

import (
	"strings"
	"testing"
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
	for _, want := range []string{"À regarder d'abord", "nouvelle cette semaine", `href="/failles?since=7#findings"`, "data-registry", "Afficher les 1 lignes", "GHSA-aaaa-bbbb-cccc"} {
		if !strings.Contains(body, want) {
			t.Errorf("/failles sans %q", want)
		}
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
