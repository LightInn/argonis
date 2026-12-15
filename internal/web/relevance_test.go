package web

import (
	"context"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/store"
)

// Ajoute à la cible du jeu de test un outil système de la couche de base avec deux failles graves.
func seedNoise(t *testing.T, st *store.Store) {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:sha256:blog", []store.Pkg{
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"},
		{Ecosystem: "Debian:12", Name: "perl", Version: "5.36.0"},
	}, ""))
	for _, id := range []string{"DEBIAN-CVE-2026-0101", "DEBIAN-CVE-2026-0102"} {
		must(st.UpsertVuln(ctx, store.Vuln{ID: id, Summary: "perl: Archive::Tar traversal", Severity: "CRITICAL", Score: 9.8, CVEs: []string{strings.TrimPrefix(id, "DEBIAN-")}}))
	}
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Debian:12", Name: "perl", Version: "5.36.0"},
		[]store.PkgVuln{{VulnID: "DEBIAN-CVE-2026-0101"}, {VulnID: "DEBIAN-CVE-2026-0102"}}))
}

func TestNoiseHiddenByDefaultButConsultable(t *testing.T) {
	st := seed(t)
	seedNoise(t, st)
	s, _ := New(st, "", "test")
	h := s.Handler()

	_, body, _ := get(t, h, "GET", "/findings", nil)
	if !strings.Contains(body, "CVE-2026-1111") || strings.Contains(body, "CVE-2026-0101") {
		t.Fatalf("par défaut : la faille pertinente seule est listée:\n%s", body)
	}
	_, body, _ = get(t, h, "GET", "/failles", nil)
	_, projets, _ := get(t, h, "GET", "/projets", nil)
	if !strings.Contains(body, "2 faille(s) masquée(s)") || !strings.Contains(projets, "+2 masquées") {
		t.Errorf("le bruit doit être annoncé sur la vue d'ensemble:\n%s", body)
	}

	_, body, _ = get(t, h, "GET", "/findings?relevance=noise", nil)
	for _, want := range []string{"noise-group", "<code>perl</code>", "CVE-2026-0101", "CVE-2026-0102", "supposé", "outil de la couche de base"} {
		if !strings.Contains(body, want) {
			t.Errorf("vue du bruit : %q absent:\n%s", want, body)
		}
	}
	if strings.Contains(body, "CVE-2026-1111") {
		t.Error("la vue du bruit ne doit pas contenir les pertinentes")
	}

	_, body, _ = get(t, h, "GET", "/findings?relevance=all", nil)
	if !strings.Contains(body, "CVE-2026-1111") || !strings.Contains(body, "CVE-2026-0101") {
		t.Errorf("« toutes » doit tout montrer:\n%s", body)
	}
	// Un filtre inconnu retombe sur le défaut au lieu de tout afficher.
	if _, body, _ = get(t, h, "GET", "/findings?relevance=x", nil); strings.Contains(body, "CVE-2026-0101") {
		t.Error("valeur inconnue : défaut attendu")
	}
	// La page d'une faille montre tout, avec la pertinence.
	_, body, _ = get(t, h, "GET", "/vulns/DEBIAN-CVE-2026-0101", nil)
	if !strings.Contains(body, "relv-unlikely") {
		t.Errorf("la page de la faille doit afficher sa pertinence:\n%s", body)
	}
}
