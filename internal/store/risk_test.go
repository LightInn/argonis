package store

import (
	"testing"
	"time"
)

func TestRiskRankingPutsUrgentThenExploitedFirst(t *testing.T) {
	now := time.Now()
	fs := []Finding{
		{FindingTarget: &FindingTarget{TargetID: "a", TargetName: "a"}, FindingVuln: &FindingVuln{VulnID: "V1", Severity: "HIGH"}, FindingPackage: &FindingPackage{}, Priority: 55, Relevance: "relevant", FirstSeen: now},
		{FindingTarget: &FindingTarget{TargetID: "a", TargetName: "a"}, FindingVuln: &FindingVuln{VulnID: "V2", Severity: "HIGH"}, FindingPackage: &FindingPackage{}, Priority: 52, Relevance: "relevant", FirstSeen: now},
		{FindingTarget: &FindingTarget{TargetID: "b", TargetName: "b", CoolifyName: "blog", CoolifyProject: "perso", Exposed: true}, FindingVuln: &FindingVuln{VulnID: "V3", KEV: true, Severity: "CRITICAL"}, FindingPackage: &FindingPackage{}, Priority: 90, Relevance: "relevant", FirstSeen: now.Add(-30 * 24 * time.Hour)},
		{FindingTarget: &FindingTarget{TargetID: "c", TargetName: "c"}, FindingVuln: &FindingVuln{VulnID: "V4", Severity: "CRITICAL"}, FindingPackage: &FindingPackage{}, Priority: 99, Relevance: "unused", FirstSeen: now}, // bruit : ignoré
	}
	r := RiskRanking(fs)
	if len(r) != 2 || r[0].ID != "b" || r[0].Name != "blog" || r[0].Project != "perso" || r[0].Urgent != 1 || r[0].KEV != 1 || !r[0].Exposed {
		t.Fatalf("classement : %+v", r)
	}
	if r[1].ID != "a" || r[1].Total != 2 || r[1].Max != 55 || r[1].High != 2 {
		t.Errorf("second : %+v", r[1])
	}
	if got := NewSince(fs, now.Add(-24*time.Hour)); len(got) != 2 {
		t.Errorf("nouvelles failles pertinentes : %d", len(got))
	}
	if DistinctVulns(append(fs, fs[0])) != 4 {
		t.Error("failles distinctes")
	}
}
