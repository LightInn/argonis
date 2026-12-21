package store

import (
	"context"
	"testing"
	"time"
)

type histFixture struct {
	t  *testing.T
	st *Store
}

// ctx : le contexte du test, annulé à sa fin.
func (h *histFixture) ctx() context.Context { return h.t.Context() }

func newHist(t *testing.T) *histFixture {
	t.Helper()
	h := &histFixture{t: t, st: openTest(t)}
	for _, v := range []Vuln{{ID: "CVE-A", Severity: "HIGH", Score: 7.5}, {ID: "CVE-B", Severity: "CRITICAL", Score: 9.8}, {ID: "CVE-C", Severity: "MEDIUM", Score: 5}} {
		must(t, h.st.UpsertVuln(h.ctx(), v))
	}
	must(t, h.st.SetPackageVulns(h.ctx(), PkgKey{"npm", "tar", "7.5.23"}, []PkgVuln{{VulnID: "CVE-A", Fixed: "8.0.0"}}))
	must(t, h.st.SetPackageVulns(h.ctx(), PkgKey{"Debian:12", "openssl", "3.0.1"}, []PkgVuln{{VulnID: "CVE-B", Fixed: "3.0.2"}}))
	return h
}

// app déploie une application Coolify (développée par vous : ses failles sont pertinentes).
func (h *histFixture) app(id string, pkgs ...Pkg) {
	src := "image:" + id
	must(h.t, h.st.ReplacePackages(h.ctx(), src, pkgs, ""))
	must(h.t, h.st.SyncTargets(h.ctx(), "vps1", []Target{{ID: "vps1/container:" + id, Kind: "container", Name: "app", Image: "app:1", Source: src, CoolifyGit: "moi/app", CoolifyName: "app", Project: "prod"}}, ""))
}

func (h *histFixture) record() {
	h.t.Helper()
	must(h.t, h.st.RecordHistory(h.ctx()))
}

func (h *histFixture) events() map[string]HistoryEvent {
	h.t.Helper()
	evs, _, err := h.st.History(h.ctx(), WholeFleet, HistoryFilter{Noise: true})
	must(h.t, err)
	out := map[string]HistoryEvent{}
	for _, e := range evs {
		out[e.Kind+" "+e.VulnID] = e
	}
	return out
}

var (
	tarOld  = Pkg{Ecosystem: "npm", Name: "tar", Version: "7.5.23", Location: "app/pnpm-lock.yaml", Dep: "direct"}
	tarNew  = Pkg{Ecosystem: "npm", Name: "tar", Version: "8.1.5", Location: "app/pnpm-lock.yaml", Dep: "direct"}
	openssl = Pkg{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1", Location: "var/lib/dpkg/status"}
)

func TestHistoryFirstRunOnlyRemembers(t *testing.T) {
	h := newHist(t)
	h.app("app", tarOld, openssl)
	h.record()
	if evs := h.events(); len(evs) != 0 {
		t.Fatalf("les failles déjà là ne sont pas des nouvelles : %v", evs)
	}
	if v, _ := h.st.Meta(h.ctx(), MetaHistorySince); v == "" {
		t.Fatal("début du suivi non retenu")
	}
	h.record()
	if evs := h.events(); len(evs) != 0 {
		t.Fatalf("rien n'a changé : %v", evs)
	}
}

func TestHistoryRecordsFixNewAndGone(t *testing.T) {
	h := newHist(t)
	h.app("app", tarOld, openssl)
	h.record()

	h.app("app", tarNew, openssl) // pnpm monte tar
	must(t, h.st.SetPackageVulns(h.ctx(), PkgKey{"Debian:12", "openssl", "3.0.1"}, []PkgVuln{{VulnID: "CVE-B", Fixed: "3.0.2"}, {VulnID: "CVE-C"}}))
	h.record()
	evs := h.events()
	fix, ok := evs["fixed CVE-A"]
	if !ok || fix.Package != "tar" || fix.Version != "7.5.23" || fix.ToVersion != "8.1.5" || fix.TargetName != "app" || fix.OpenedAt.IsZero() {
		t.Fatalf("correction : %+v (%v)", fix, evs)
	}
	if _, ok := evs["new CVE-C"]; !ok || len(evs) != 2 {
		t.Fatalf("nouvelle faille : %v", evs)
	}

	must(t, h.st.SyncTargets(h.ctx(), "vps1", nil, "")) // le conteneur est supprimé
	h.record()
	evs = h.events()
	if _, ok := evs["gone CVE-B"]; !ok {
		t.Fatalf("cible retirée : %v", evs)
	}
	if _, ok := evs["gone CVE-C"]; !ok {
		t.Fatalf("cible retirée : %v", evs)
	}

	st, err := h.st.HistoryStats(h.ctx(), WholeFleet, 30, time.UTC)
	must(t, err)
	if st.Today.Resolved != 3 || st.Today.Fixed != 1 || st.Today.Gone != 2 || st.Today.New != 1 || st.ResolvedAllTime != 3 {
		t.Fatalf("stats du jour : %+v", st.Today)
	}
	if last := st.Days[len(st.Days)-1]; last.Resolved != 3 || last.New != 1 || last.Open != 0 {
		t.Fatalf("dernier jour : %+v", last)
	}
	if st.Today.Urgent > st.Today.Resolved {
		t.Fatalf("urgentes disparues : %+v", st.Today)
	}
}

func TestHistoryRemovedAndWithdrawn(t *testing.T) {
	h := newHist(t)
	h.app("app", tarOld, openssl)
	h.record()
	h.app("app", openssl)                                                                // tar n'est plus installé
	must(t, h.st.SetPackageVulns(h.ctx(), PkgKey{"Debian:12", "openssl", "3.0.1"}, nil)) // l'avis ne touche plus cette version
	h.record()
	evs := h.events()
	if _, ok := evs["removed CVE-A"]; !ok {
		t.Errorf("paquet retiré : %v", evs)
	}
	if _, ok := evs["withdrawn CVE-B"]; !ok {
		t.Errorf("avis révisé : %v", evs)
	}
}

// La cible nommée avec le suffixe d'un déploiement prend son nom stable : rien ne change.
func TestHistoryFollowsRenamedTarget(t *testing.T) {
	h := newHist(t)
	h.app("app-20261215T090115", tarOld)
	h.record()
	must(t, h.st.SyncTargets(h.ctx(), "vps1", nil, ""))
	h.app("app", tarOld)
	h.record()
	if evs := h.events(); len(evs) != 0 {
		t.Fatalf("un renommage n'est ni une correction ni une nouvelle faille : %v", evs)
	}
}

func TestHistoryRelevantOnlyByDefault(t *testing.T) {
	h := newHist(t)
	h.app("app", tarOld)
	src := "image:runner"
	must(t, h.st.ReplacePackages(h.ctx(), src, []Pkg{openssl}, ""))
	must(t, h.st.SyncTargets(h.ctx(), "vps2", []Target{{ID: "vps2/container:runner", Kind: "container", Name: "runner", Image: "runner:1", Source: src}}, ""))
	h.record()
	must(t, h.st.SyncTargets(h.ctx(), "vps2", nil, ""))
	h.app("app", tarNew)
	h.record()
	evs, _, err := h.st.History(h.ctx(), WholeFleet, HistoryFilter{})
	must(t, err)
	if len(evs) != 1 || evs[0].VulnID != "CVE-A" {
		t.Fatalf("l'image utilisée telle quelle est du bruit : %+v", evs)
	}
	all, _, err := h.st.History(h.ctx(), WholeFleet, HistoryFilter{Noise: true})
	must(t, err)
	if len(all) != 2 {
		t.Fatalf("bruit compris : %+v", all)
	}
}

func TestHistoryIncludesTriage(t *testing.T) {
	h := newHist(t)
	h.app("app", tarOld)
	h.record()
	must(t, h.st.SetTriage(h.ctx(), "vps1/container:app", "CVE-A", StatusInProgress, "PR ouverte", time.Time{}))
	evs, _, err := h.st.History(h.ctx(), WholeFleet, HistoryFilter{Kind: EventTriage})
	must(t, err)
	if len(evs) != 1 || evs[0].Status != StatusInProgress || evs[0].Note != "PR ouverte" || evs[0].TargetName != "app" {
		t.Fatalf("décision : %+v", evs)
	}
}

func TestHistoryUntilAndNewSeverity(t *testing.T) {
	h := newHist(t)
	h.app("app", tarOld)
	h.record()
	h.app("app", tarOld, openssl)
	h.record()
	now := time.Now()
	evs, _, err := h.st.History(h.ctx(), WholeFleet, HistoryFilter{Since: now.Add(-time.Hour), Until: now.Add(time.Hour)})
	must(t, err)
	if len(evs) != 1 || evs[0].VulnID != "CVE-B" {
		t.Fatalf("dans la fenêtre : %+v", evs)
	}
	if evs, _, _ = h.st.History(h.ctx(), WholeFleet, HistoryFilter{Until: now.Add(-time.Hour)}); len(evs) != 0 {
		t.Fatalf("avant la fenêtre : %+v", evs)
	}
	st, err := h.st.HistoryStats(h.ctx(), WholeFleet, 7, time.Local)
	must(t, err)
	if d := st.Days[len(st.Days)-1]; d.New != 1 || d.NewSeverity != "CRITICAL" {
		t.Errorf("aujourd'hui : %+v", d)
	}
}
