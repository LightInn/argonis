package store

import (
	"context"
	"testing"
	"time"
)

var tPR = time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

func samplePR(n int, file string) RepoPR {
	return RepoPR{
		Scope: "infra", Number: n, Title: "update", URL: "https://github.com/o/r/pull/1", Branch: "renovate/x",
		CI: "success", UpdatedAt: tPR, Changes: []PRChange{{File: file, Old: "v1", New: "v2", Context: "repository: a/b"}},
	}
}

func TestReplaceRepoPRsIsPerScope(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	b := samplePR(9, "b.yaml")
	b.Scope = "autre"
	must(t, s.ReplaceRepoPRs(ctx, "infra", []RepoPR{samplePR(1, "a.yaml"), samplePR(2, "a.yaml")}))
	must(t, s.ReplaceRepoPRs(ctx, "autre", []RepoPR{b}))
	must(t, s.ReplaceRepoPRs(ctx, "infra", []RepoPR{samplePR(3, "a.yaml")})) // 1 et 2 fermées
	got, err := s.RepoPRs(ctx)
	must(t, err)
	n := map[string][]int{}
	for _, p := range got {
		n[p.Scope] = append(n[p.Scope], p.Number)
	}
	if len(n["infra"]) != 1 || n["infra"][0] != 3 || len(n["autre"]) != 1 {
		t.Fatalf("%v", n)
	}
}

func TestRepoPRsRoundTripChanges(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	p := samplePR(5, "a.yaml")
	p.Draft, p.Conflict, p.Merged, p.MergedAt = true, true, true, tPR.Add(time.Hour)
	p.Changes = append(p.Changes, PRChange{File: "b.yaml", Old: "1.0", New: "1.1", Context: "chart: x"})
	must(t, s.ReplaceRepoPRs(ctx, "infra", []RepoPR{p}))
	got, _ := s.RepoPRs(ctx)
	if len(got) != 1 || len(got[0].Changes) != 2 || !got[0].Draft || !got[0].Conflict || !got[0].Merged || !got[0].MergedAt.Equal(p.MergedAt) ||
		got[0].Changes[1].File != "b.yaml" || got[0].Changes[1].Context != "chart: x" || got[0].CI != "success" {
		t.Fatalf("%+v", got)
	}
	up, _ := s.RepoPRUpdated(ctx, "infra")
	if !up[5].Equal(tPR) {
		t.Fatalf("RepoPRUpdated = %v", up)
	}
}

func TestPurgeRepoPRsAndBumps(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	must(t, s.ReplaceRepoPRs(ctx, "infra", []RepoPR{samplePR(1, "a.yaml")}))
	must(t, s.ReplaceRepoPRs(ctx, "retire", []RepoPR{samplePR(2, "a.yaml")}))
	must(t, s.ReplaceBumps(ctx, "retire", []Bump{{ID: "r1", Scope: "retire", Kind: "image", Name: "x", Current: "1", Latest: "2"}}))
	must(t, s.ReplaceBumps(ctx, "conteneurs", []Bump{{ID: "c1", Scope: "conteneurs", Kind: "image", Name: "y", Current: "1", Latest: "2"}}))
	must(t, s.PurgeRepoPRs(ctx, []string{"infra"}))
	must(t, s.PurgeBumps(ctx, []string{"infra"}))
	prs, _ := s.RepoPRs(ctx)
	bs, _ := s.Bumps(ctx, false)
	if len(prs) != 1 || prs[0].Scope != "infra" {
		t.Errorf("PR : %+v", prs)
	}
	if len(bs) != 1 || bs[0].Scope != "conteneurs" {
		t.Errorf("« conteneurs » reste, le dépôt retiré part : %+v", bs)
	}
}
