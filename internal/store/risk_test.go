package store

import (
	"testing"
	"time"
)

func TestRiskRankingPutsUrgentThenExploitedFirst(t *testing.T) {
	now := time.Now()
	fs := []Finding{
		{TargetID: "a", TargetName: "a", VulnID: "V1", Priority: 55, Relevance: "relevant", Severity: "HIGH", FirstSeen: now},
		{TargetID: "a", TargetName: "a", VulnID: "V2", Priority: 52, Relevance: "relevant", Severity: "HIGH", FirstSeen: now},
		{TargetID: "b", TargetName: "b", CoolifyName: "blog", CoolifyProject: "perso", VulnID: "V3", Priority: 90, KEV: true, Exposed: true, Relevance: "relevant", Severity: "CRITICAL", FirstSeen: now.Add(-30 * 24 * time.Hour)},
		{TargetID: "c", TargetName: "c", VulnID: "V4", Priority: 99, Relevance: "unused", Severity: "CRITICAL", FirstSeen: now}, // bruit : ignoré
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
