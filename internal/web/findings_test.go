package web

import (
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

func testFinding(id string, v *store.FindingVuln, p *store.FindingPackage, seen time.Time, status string) store.Finding {
	return store.Finding{FindingTarget: &store.FindingTarget{TargetID: id}, FindingVuln: v, FindingPackage: p, FirstSeen: seen, Status: status}
}

// Une faille répétée sur plusieurs cibles tient en une ligne, sauf sur la fiche d'une cible.
func TestFindingGroups(t *testing.T) {
	now := time.Now()
	pkg := &store.FindingPackage{Ecosystem: "Debian:12", Package: "openssl", Version: "3.0.1"}
	other := &store.FindingPackage{Ecosystem: "Debian:12", Package: "openssl", Version: "3.0.2"}
	vuln := &store.FindingVuln{VulnID: "CVE-1"}
	fs := []store.Finding{
		testFinding("a", vuln, pkg, now.Add(-72*time.Hour), ""),
		testFinding("b", vuln, other, now.Add(-72*time.Hour), ""),
		testFinding("c", vuln, pkg, now.Add(-time.Hour), store.StatusInProgress),
	}
	gs := findingGroups(fs, false, now)
	if len(gs) != 2 || gs[0].First.TargetID != "a" || len(gs[0].Members) != 2 || gs[0].More() != 1 || !gs[0].New || gs[1].New {
		t.Fatalf("regroupement : %+v", gs)
	}
	if gs[0].Tracked != 1 || gs[1].Tracked != 0 {
		t.Errorf("suivi : %d et %d constats suivis", gs[0].Tracked, gs[1].Tracked)
	}
	if gs := findingGroups(fs, true, now); len(gs) != 3 {
		t.Errorf("fiche d'une cible : une ligne par constat, %d lignes", len(gs))
	}
}

// La pagination compte des lignes : une faille dont les constats sont dispersés dans la
// liste (priorités différentes d'une cible à l'autre) n'apparaît que sur une page.
func TestGroupRefsPagesByRow(t *testing.T) {
	now := time.Now()
	v1, v2, v3 := &store.FindingVuln{VulnID: "CVE-1"}, &store.FindingVuln{VulnID: "CVE-2"}, &store.FindingVuln{VulnID: "CVE-3"}
	pkg := &store.FindingPackage{Package: "openssl", Version: "1"}
	fs := []store.Finding{
		testFinding("a", v1, pkg, now, ""),
		testFinding("a", v2, pkg, now, ""),
		testFinding("a", v3, pkg, now, ""),
		testFinding("b", v1, pkg, now, ""),
		testFinding("c", v1, pkg, now, ""),
		testFinding("b", v3, pkg, now, ""),
	}
	refs := make([]*store.Finding, len(fs))
	for i := range fs {
		refs[i] = &fs[i]
	}
	first := groupRefs(refs, 0, 2, now)
	if first.Total != 3 || len(first.Groups) != 2 || first.Groups[0].First.VulnID != "CVE-1" || first.Groups[0].More() != 2 {
		t.Fatalf("première page : %+v", first)
	}
	next := groupRefs(refs, 2, 2, now)
	if len(next.Groups) != 1 || next.Groups[0].First.VulnID != "CVE-3" || next.Groups[0].More() != 1 {
		t.Fatalf("page suivante : %+v", next)
	}
	if end := groupRefs(refs, 9, 2, now); len(end.Groups) != 0 {
		t.Errorf("au-delà de la fin : %d lignes", len(end.Groups))
	}
}

// « corrigée en X » seulement quand chaque paquet touché a ce correctif.
func TestFixedOf(t *testing.T) {
	now := time.Now()
	v := &store.FindingVuln{VulnID: "GHSA-1"}
	a := &store.FindingPackage{Package: "a", Version: "1"}
	b := &store.FindingPackage{Package: "b", Version: "1"}
	fixed := func(x store.Finding) store.Finding { x.Fixed = "2"; return x }
	if f, n, of := fixedOf([]store.Finding{fixed(testFinding("x", v, a, now, "")), testFinding("y", v, b, now, "")}); f != "" || n != 1 || of != 2 {
		t.Errorf("un paquet sans correctif : %q, %d sur %d", f, n, of)
	}
	if f, n, of := fixedOf([]store.Finding{fixed(testFinding("x", v, a, now, "")), fixed(testFinding("y", v, a, now, ""))}); f != "2" || n != 1 || of != 1 {
		t.Errorf("même paquet partout : %q, %d sur %d", f, n, of)
	}
}

// À faire : une remarque générale (Notes) répétée par deux gestes est dite une fois ; les
// consignes restent, même quand elles ressemblent à une remarque.
func TestCommonSteps(t *testing.T) {
	note, step := "Le nombre de failles corrigées dépend de l'éditeur.", "Le tag suit la dernière version : retélécharger."
	withNote := store.Action{Steps: []string{step, note}, Notes: []string{note}}
	acts := []store.Action{withNote, withNote, {Steps: []string{step}}}
	common, out := commonSteps(acts)
	if len(common) != 1 || common[0] != note {
		t.Fatalf("remarques communes : %q", common)
	}
	for i, a := range out {
		if len(a.Steps) != 1 || a.Steps[0] != step {
			t.Errorf("geste %d : %q", i, a.Steps)
		}
	}
	if len(acts[0].Steps) != 2 {
		t.Error("les étapes du plan partagé ont été modifiées")
	}
}
