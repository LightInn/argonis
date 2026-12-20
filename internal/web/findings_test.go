package web

import (
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// Une faille répétée sur plusieurs cibles tient en une ligne, sauf sur la fiche d'une cible.
func TestFindingGroups(t *testing.T) {
	now := time.Now()
	pkg := &store.FindingPackage{Ecosystem: "Debian:12", Package: "openssl", Version: "3.0.1"}
	other := &store.FindingPackage{Ecosystem: "Debian:12", Package: "openssl", Version: "3.0.2"}
	vuln := &store.FindingVuln{VulnID: "CVE-1"}
	at := func(id string, p *store.FindingPackage, seen time.Time) store.Finding {
		return store.Finding{FindingTarget: &store.FindingTarget{TargetID: id}, FindingVuln: vuln, FindingPackage: p, FirstSeen: seen}
	}
	fs := []store.Finding{
		at("a", pkg, now.Add(-72*time.Hour)),
		at("b", other, now.Add(-72*time.Hour)),
		at("c", pkg, now.Add(-time.Hour)),
	}
	gs := findingGroups(fs, store.FindingFilter{}, now)
	if len(gs) != 2 || gs[0].First.TargetID != "a" || len(gs[0].Members) != 2 || gs[0].More() != 1 || !gs[0].New || gs[1].New {
		t.Fatalf("regroupement : %+v", gs)
	}
	if gs := findingGroups(fs, store.FindingFilter{TargetID: "a"}, now); len(gs) != 3 {
		t.Errorf("fiche d'une cible : une ligne par constat, %d lignes", len(gs))
	}
}
