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
	gs := findingGroups(fs, now)
	if len(gs) != 2 || gs[0].First.TargetID != "a" || len(gs[0].Members) != 2 || gs[0].More() != 1 || !gs[0].New || gs[1].New {
		t.Fatalf("regroupement : %+v", gs)
	}
	if gs[0].Tracked != 1 || gs[1].Tracked != 0 {
		t.Errorf("suivi : %d et %d constats suivis", gs[0].Tracked, gs[1].Tracked)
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

// Les failles du noyau d'une machine se replient en une ligne, sauf celles exploitées en
// vrai ; le total reste compté en failles, la pagination en lignes.
func TestGroupRefsFoldsKernel(t *testing.T) {
	now := time.Now()
	host := &store.FindingTarget{TargetID: "h1/host", TargetName: "h1", Kind: store.KindHost}
	kernel := &store.FindingPackage{Ecosystem: "Debian:13", Package: "linux", Version: "6.12.48-1"}
	ssl := &store.FindingPackage{Ecosystem: "Debian:13", Package: "openssl", Version: "3.5.1-1"}
	at := func(v *store.FindingVuln, p *store.FindingPackage, fixed string) store.Finding {
		return store.Finding{FindingTarget: host, FindingVuln: v, FindingPackage: p, Fixed: fixed, FirstSeen: now.Add(-72 * time.Hour)}
	}
	fs := []store.Finding{
		at(&store.FindingVuln{VulnID: "KEV-1", KEV: true}, kernel, ""),
		at(&store.FindingVuln{VulnID: "K-1"}, kernel, "6.12.57-1"),
		at(&store.FindingVuln{VulnID: "SSL-1"}, ssl, "3.5.1-2"),
		at(&store.FindingVuln{VulnID: "K-2"}, kernel, ""),
		at(&store.FindingVuln{VulnID: "K-3"}, kernel, ""),
	}
	refs := make([]*store.Finding, len(fs))
	for i := range fs {
		refs[i] = &fs[i]
	}
	p := groupRefs(refs, 0, 10, now)
	if p.Total != 5 || p.Lines != 3 || len(p.Groups) != 3 {
		t.Fatalf("total %d, lignes %d : %+v", p.Total, p.Lines, p.Groups)
	}
	if g := p.Groups[0]; g.Family != "" || g.First.VulnID != "KEV-1" {
		t.Errorf("la faille exploitée reste une ligne : %+v", g)
	}
	k := p.Groups[1]
	if k.Family != familyKernel || k.Rows != 3 || k.Fixable != 1 || len(k.Members) != 3 || k.First.VulnID != "K-1" || k.Hidden() != 0 || len(k.Targets) != 1 {
		t.Errorf("famille du noyau : %+v", k)
	}
	if g := p.Groups[2]; g.Family != "" || g.First.VulnID != "SSL-1" {
		t.Errorf("openssl : %+v", g)
	}
	// Pages d'une ligne : la famille n'occupe que la deuxième.
	if second := groupRefs(refs, 1, 1, now); second.Total != 5 || len(second.Groups) != 1 || second.Groups[0].Rows != 3 {
		t.Errorf("deuxième page : %+v", second)
	}
	if third := groupRefs(refs, 2, 1, now); len(third.Groups) != 1 || third.Groups[0].First.VulnID != "SSL-1" {
		t.Errorf("troisième page : %+v", third)
	}
	// Une seule faille du noyau ne se replie pas.
	if one := groupRefs(refs[:2], 0, 10, now); one.Lines != 2 || one.Groups[1].Family != "" {
		t.Errorf("une faille seule : %+v", one.Groups)
	}
}

// Des dizaines de failles sans correctif d'un même paquet se replient ; celles qui ont un
// correctif, ou les exploitées en vrai, restent des lignes ; sous le seuil, rien ne se replie.
func TestGroupRefsFoldsPackageFamily(t *testing.T) {
	now := time.Now()
	ctr := &store.FindingTarget{TargetID: "vps1/container:a", TargetName: "a", Kind: "container"}
	img := &store.FindingPackage{Ecosystem: "Debian:12", Package: "imagemagick", Version: "8:6.9.11"}
	fs := []store.Finding{
		{FindingTarget: ctr, FindingVuln: &store.FindingVuln{VulnID: "FIXED"}, FindingPackage: img, Fixed: "8:6.9.12"},
		{FindingTarget: ctr, FindingVuln: &store.FindingVuln{VulnID: "KEV", KEV: true}, FindingPackage: img},
	}
	for i := range familyMin[familyPackage] {
		fs = append(fs, store.Finding{FindingTarget: ctr, FindingVuln: &store.FindingVuln{VulnID: "IM-" + string(rune('A'+i))}, FindingPackage: img})
	}
	refs := make([]*store.Finding, len(fs))
	for i := range fs {
		refs[i] = &fs[i]
	}
	p := groupRefs(refs, 0, 50, now)
	if p.Total != len(fs) || p.Lines != 3 || p.Groups[2].Family != familyPackage || p.Groups[2].Rows != familyMin[familyPackage] || p.Groups[2].Fixable != 0 {
		t.Fatalf("total %d, lignes %d : %+v", p.Total, p.Lines, p.Groups)
	}
	if below := groupRefs(refs[:len(refs)-1], 0, 50, now); below.Lines != len(refs)-1 {
		t.Errorf("sous le seuil : %d lignes", below.Lines)
	}
}
