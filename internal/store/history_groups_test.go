package store

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func (h *histFixture) journal(f HistoryFilter) []HistoryGroup {
	h.t.Helper()
	gs, _, err := h.st.HistoryJournal(h.ctx(), WholeFleet, f)
	must(h.t, err)
	return gs
}

// Issue 49 : une cause, une entrée.
func TestHistoryJournalGroupsByCause(t *testing.T) {
	h := newHist(t)
	ctx := h.ctx()
	kernel := func(v string) Pkg { return Pkg{Ecosystem: "Ubuntu:24.04", Name: "linux", Version: v, Dep: "system"} }
	must(t, h.st.SetPackageVulns(ctx, PkgKey{"Ubuntu:24.04", "linux", "6.8.0-1"}, []PkgVuln{{VulnID: "CVE-A"}, {VulnID: "CVE-B"}, {VulnID: "CVE-C"}}))
	for i := range 3 {
		must(t, h.st.SetPackageVulns(ctx, PkgKey{"npm", fmt.Sprintf("lib%d", i), "1.0.0"}, []PkgVuln{{VulnID: "CVE-C", Fixed: "2.0.0"}}))
	}
	deploy := func(tar Pkg, kv, lib string) {
		libs := []Pkg{}
		for i := range 3 {
			libs = append(libs, Pkg{Ecosystem: "npm", Name: fmt.Sprintf("lib%d", i), Version: lib, Dep: "direct"})
		}
		must(t, h.st.ReplacePackages(ctx, "host:vps1", []Pkg{kernel(kv)}, ""))
		must(t, h.st.ReplacePackages(ctx, "image:a", []Pkg{tar}, ""))
		must(t, h.st.ReplacePackages(ctx, "image:b", []Pkg{tar}, ""))
		must(t, h.st.ReplacePackages(ctx, "image:c", libs, ""))
		ts := []Target{{ID: "vps1/host", Kind: KindHost, Name: "vps1", Source: "host:vps1"}}
		for _, n := range []string{"a", "b", "c"} {
			ts = append(ts, Target{ID: "vps1/container:" + n, Kind: "container", Name: n, Image: n + ":1", Source: "image:" + n, CoolifyGit: "moi/" + n, Project: "prod"})
		}
		must(t, h.st.SyncTargets(ctx, "vps1", ts, ""))
	}
	deploy(tarOld, "6.8.0-1", "1.0.0")
	h.record()
	deploy(tarNew, "6.8.0-2", "2.0.0")
	h.record()

	gs := slices.DeleteFunc(h.journal(HistoryFilter{}), func(g HistoryGroup) bool { return g.IsLog() })
	if len(gs) != 3 {
		t.Fatalf("%d entrées : %+v", len(gs), gs)
	}
	by := map[string]HistoryGroup{}
	for _, g := range gs {
		by[g.Package] = g
	}
	if g := by["linux"]; !g.Kernel || g.Count != 3 || g.Version != "6.8.0-1" || g.ToVersion != "6.8.0-2" || g.TargetID != "vps1/host" || g.VulnID != "CVE-B" || g.Severity != "CRITICAL" {
		t.Errorf("noyau : %+v", g)
	}
	if g := by["tar"]; g.Targets != 2 || g.TargetID != "" || !slices.Equal(g.TargetNames, []string{"a", "b"}) || g.ToVersion != "8.1.5" || g.Project != "prod" {
		t.Errorf("dépendance : %+v", g)
	}
	if g := by[""]; g.TargetName != "c" || g.Packages != 3 || g.Count != 3 {
		t.Errorf("image : %+v", g)
	}

	// Les gestes partis avec leurs failles sont accomplis.
	done := h.journal(HistoryFilter{Kind: KindOther})
	if len(done) == 0 || done[0].Kind != EventActionDone || done[0].Title == "" {
		t.Errorf("gestes accomplis : %+v", done)
	}
	for name, f := range map[string]HistoryFilter{
		"recherche": {Query: "LINUX"}, "gravité": {Severity: "HIGH", Package: "linux"}, "machine et paquet": {Node: "vps1", Package: "linux"},
	} {
		if gs := slices.DeleteFunc(h.journal(f), func(g HistoryGroup) bool { return g.IsLog() }); len(gs) != 1 || gs[0].Package != "linux" {
			t.Errorf("%s : %+v", name, gs)
		}
	}
	if gs := h.journal(HistoryFilter{Node: "vps"}); len(gs) != 0 {
		t.Errorf("machine inconnue : %+v", gs)
	}
	if gs := h.journal(HistoryFilter{Query: "100%"}); len(gs) != 0 {
		t.Errorf("joker : %+v", gs)
	}
	if gs, more, err := h.st.HistoryJournal(ctx, WholeFleet, HistoryFilter{Kind: KindResolved, Limit: 2}); err != nil || len(gs) != 2 || !more {
		t.Errorf("pagination : %d %v %v", len(gs), more, err)
	}
	delays, err := h.st.HistoryFixDelays(ctx, WholeFleet, time.Now().Add(-time.Hour))
	must(t, err)
	if len(delays) != 3 || delays[0].Severity != "CRITICAL" {
		t.Errorf("délais : %+v", delays)
	}
	curve, err := h.st.HistoryCurve(ctx, WholeFleet, 90, time.UTC)
	must(t, err)
	if len(curve) != 1 || curve[0].Relevant != 0 {
		t.Errorf("courbe : %+v", curve)
	}
}

func TestHistoryDecisionsAndTimeline(t *testing.T) {
	h := newHist(t)
	h.two("app", "autre")
	h.record()
	_, err := h.st.SetTriageGroup(h.ctx(), "vps1/container:app", "CVE-A", StatusAccepted, "serveur interne", time.Time{})
	must(t, err)
	gs := h.journal(HistoryFilter{Kind: EventTriage, Query: "interne"})
	if len(gs) != 1 || gs[0].Targets != 2 || gs[0].Status != StatusAccepted || gs[0].VulnID != "CVE-A" {
		t.Fatalf("décision groupée : %+v", gs)
	}
	h.exec(`UPDATE history_open SET opened_at = '2026-01-02T03:04:05Z'`)
	line, _, err := h.st.HistoryTimeline(h.ctx(), WholeFleet, HistoryFilter{VulnID: "CVE-A"})
	must(t, err)
	if len(line) != 2 || line[0].Kind != EventTriage || line[1].Kind != EventSeen || line[1].Targets != 2 {
		t.Errorf("frise : %+v", line)
	}
	old, err := h.st.HistoryOldUrgent(h.ctx(), WholeFleet, 7)
	must(t, err)
	if old.Vulns != 0 { // sans KEV ni exposition, aucune n'est urgente
		t.Errorf("urgentes : %+v", old)
	}
	h.exec(`UPDATE history_open SET kev = 1`)
	old, err = h.st.HistoryOldUrgent(h.ctx(), WholeFleet, 7)
	must(t, err)
	if old.Vulns != 1 || old.Targets != 2 || !slices.Equal(old.Examples, []string{"CVE-B"}) { // CVE-A est acceptée
		t.Errorf("urgentes depuis longtemps : %+v", old)
	}
}

func TestHistoryLogsPRs(t *testing.T) {
	h := newHist(t)
	pr := func(n int, merged bool) RepoPR {
		p := RepoPR{Number: n, Title: fmt.Sprintf("PR %d", n), URL: "https://forge.exemple.fr/x", Merged: merged}
		if merged {
			p.MergedAt = time.Now().Add(-time.Hour)
		}
		return p
	}
	must(t, h.st.ReplaceRepoPRs(h.ctx(), "infra", []RepoPR{pr(1, false), pr(2, true)}))
	if gs := h.journal(HistoryFilter{Kind: KindOther}); len(gs) != 0 {
		t.Fatalf("première lecture : %+v", gs)
	}
	must(t, h.st.ReplaceRepoPRs(h.ctx(), "infra", []RepoPR{pr(1, true), pr(2, true), pr(3, false)}))
	must(t, h.st.ReplaceRepoPRs(h.ctx(), "infra", []RepoPR{pr(1, true), pr(2, true), pr(3, false)}))
	gs := h.journal(HistoryFilter{Kind: KindOther})
	if len(gs) != 2 || gs[0].Kind != EventPROpened || gs[0].Title != "PR 3" || gs[1].Kind != EventPRMerged || gs[1].Title != "PR 1" {
		t.Errorf("PR : %+v", gs)
	}
	if gs := h.journal(HistoryFilter{KEV: true}); len(gs) != 0 {
		t.Errorf("un filtre de faille n'a pas de PR : %+v", gs)
	}
}

// Un geste qui part de la liste sans que ses failles soient corrigées n'est pas accompli, même si
// une autre faille de sa cible l'est à la même analyse.
func TestHistoryActionDone(t *testing.T) {
	h := historyRun{
		cur:   map[historyKey]*historyRow{{target: "app", vuln: "CVE-RESTE"}: {}},
		fixed: map[[2]string]bool{{"app", "CVE-PARTIE"}: true},
	}
	for want, k := range map[bool]knownAction{
		true:  {targets: []string{"app"}, vulns: []string{"CVE-PARTIE"}},
		false: {targets: []string{"app"}, vulns: []string{"CVE-PARTIE", "CVE-RESTE"}},
	} {
		if h.done(k) != want {
			t.Errorf("%v : attendu %v", k.vulns, want)
		}
	}
	if h.done(knownAction{targets: []string{"app"}, vulns: []string{"CVE-AUTRE"}}) {
		t.Error("ses failles n'ont pas bougé")
	}
}
