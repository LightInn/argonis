package store

import (
	"testing"
	"time"
)

// other ajoute une deuxième application à côté de « app ».
func (h *histFixture) two(apps ...string) {
	var ts []Target
	for _, id := range apps {
		must(h.t, h.st.ReplacePackages(h.ctx(), "image:"+id, []Pkg{tarOld, openssl}, ""))
		ts = append(ts, Target{ID: "vps1/container:" + id, Kind: "container", Name: id, Image: "app:1", Source: "image:" + id, CoolifyGit: "moi/" + id, CoolifyName: id, Project: "prod"})
	}
	must(h.t, h.st.SyncTargets(h.ctx(), "vps1", ts, ""))
}

func (h *histFixture) kinds() map[string]int {
	h.t.Helper()
	evs, _, err := h.st.History(h.ctx(), WholeFleet, HistoryFilter{Noise: true})
	must(h.t, err)
	out := map[string]int{}
	for _, e := range evs {
		out[e.Kind]++
	}
	return out
}

func (h *histFixture) exec(q string, args ...any) {
	h.t.Helper()
	_, err := h.st.db.ExecContext(h.ctx(), q, args...)
	must(h.t, err)
}

// Issue 51 : la première analyse d'une cible est un seul événement, hors des nouvelles ; son retour
// aussi, et ses failles gardent leur date.
func TestHistoryAddedTarget(t *testing.T) {
	h := newHist(t)
	h.two("app")
	h.record()
	h.two("app", "autre")
	h.record()
	evs := h.events()
	e, ok := evs["added "]
	if !ok || len(evs) != 1 || e.TargetName != "autre" || e.Count != 2 || e.CountRelevant != 2 || e.Cause != "" {
		t.Fatalf("cible ajoutée : %+v", evs)
	}
	st, err := h.st.HistoryStats(h.ctx(), WholeFleet, 30, time.UTC)
	must(t, err)
	if st.Today.New != 0 || st.Today.Added != 1 || st.Today.Known != 2 {
		t.Errorf("compteurs : %+v", st.Today)
	}
	if len(st.Days) != 1 {
		t.Errorf("%d jours, le suivi a commencé aujourd'hui", len(st.Days))
	}

	h.exec(`UPDATE history_open SET opened_at = '2026-01-02T03:04:05Z'`)
	h.two("app")
	h.record()
	h.two("app", "autre")
	h.record()
	if k := h.kinds(); k["added"] != 2 || k["new"] != 0 || k["gone"] != 2 {
		t.Fatalf("cible de retour : %v", k)
	}
	var n int
	must(t, h.st.db.QueryRowContext(h.ctx(), `SELECT COUNT(*) FROM history_open WHERE opened_at = '2026-01-02T03:04:05Z'`).Scan(&n))
	if n != 4 {
		t.Errorf("%d failles ont gardé leur date, attendu 4", n)
	}
	h.record()
	if k := h.kinds(); k["added"] != 2 {
		t.Errorf("rien n'a changé : %v", k)
	}
}

// Le pic : l'inventaire d'une cible arrive pendant le rapprochement, et n'a donc que les failles
// de paquets déjà connus ailleurs. Elle attend l'analyse suivante.
func TestHistoryWaitsForMatch(t *testing.T) {
	h := newHist(t)
	h.two("app")
	h.record()
	must(t, h.st.SetMeta(h.ctx(), MetaMatchedAt, time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)))
	h.two("app", "autre")
	h.record()
	if k := h.kinds(); len(k) != 0 {
		t.Fatalf("cible pas encore rapprochée : %v", k)
	}
	must(t, h.st.SetPackageVulns(h.ctx(), PkgKey{"npm", "tar", "7.5.23"}, []PkgVuln{{VulnID: "CVE-A"}, {VulnID: "CVE-C"}}))
	must(t, h.st.SetMeta(h.ctx(), MetaMatchedAt, time.Now().Add(time.Minute).UTC().Format(time.RFC3339)))
	h.record()
	if k := h.kinds(); k["added"] != 1 || k["new"] != 1 { // CVE-C, nouvelle sur « app »
		t.Fatalf("après le rapprochement : %v", k)
	}
}

// Une nouvelle version d'Argonis qui voit des failles déjà publiées : un événement par cible.
func TestHistoryWidenedByVersion(t *testing.T) {
	h := newHist(t)
	must(t, h.st.SetMeta(h.ctx(), MetaMatchVersion, "0.21.0"))
	h.two("app")
	h.record()
	must(t, h.st.SetMeta(h.ctx(), MetaMatchVersion, "0.22.0"))
	must(t, h.st.UpsertVuln(h.ctx(), Vuln{ID: "CVE-N", Severity: "HIGH", Score: 7, Published: time.Now().Add(time.Hour)}))
	must(t, h.st.SetPackageVulns(h.ctx(), PkgKey{"npm", "tar", "7.5.23"}, []PkgVuln{{VulnID: "CVE-A"}, {VulnID: "CVE-C"}, {VulnID: "CVE-N"}}))
	h.record()
	evs := h.events()
	if e := evs["widened "]; e.Count != 1 || e.ToVersion != "0.22.0" {
		t.Errorf("détection élargie : %+v", evs)
	}
	if e, ok := evs["new CVE-N"]; !ok || e.Cause != CauseAdvisory || len(evs) != 2 {
		t.Errorf("nouvel avis : %+v", evs)
	}
	h.two("app")
	must(t, h.st.ReplacePackages(h.ctx(), "image:app", []Pkg{tarNew, openssl}, ""))
	must(t, h.st.SetPackageVulns(h.ctx(), PkgKey{"npm", "tar", "8.1.5"}, []PkgVuln{{VulnID: "CVE-B"}}))
	h.record()
	if e := h.events()["new CVE-B"]; e.Cause != CausePackage || e.Package != "tar" {
		t.Errorf("paquet changé : %+v", e)
	}
}

// Une base d'avant : les nouvelles de la première analyse d'une cible deviennent un événement, sans
// rien perdre, et les cibles déjà vues restent connues.
func TestHistorySeedsOldBase(t *testing.T) {
	h := newHist(t)
	h.two("app")
	h.record()
	h.two("app", "autre")
	h.record()
	h.exec(`DELETE FROM history_targets`)
	h.exec(`DELETE FROM history_events`)
	h.exec(`UPDATE history_open SET opened_at = '2026-01-01T00:00:00Z' WHERE target_id LIKE '%:app'`)
	h.exec(`UPDATE history_open SET opened_at = '2026-02-01T00:00:00Z' WHERE target_id LIKE '%:autre'`)
	for _, v := range []string{"CVE-A", "CVE-B"} {
		h.exec(`INSERT INTO history_events(at, kind, target_id, vuln_id, relevance, opened_at) VALUES ('2026-02-01T00:00:00Z', 'new', 'vps1/container:autre', ?, 'relevant', '2026-02-01T00:00:00Z')`, v)
	}
	h.exec(`INSERT INTO history_events(at, kind, target_id, vuln_id, relevance, opened_at) VALUES ('2026-02-01T00:00:00Z', 'new', 'vps1/container:app', 'CVE-C', 'relevant', '2026-02-01T00:00:00Z')`)
	h.record()
	if k := h.kinds(); k["added"] != 1 || k["new"] != 1 || len(k) != 2 {
		t.Fatalf("après reprise : %v", k)
	}
	var kept int
	must(t, h.st.db.QueryRowContext(h.ctx(), `SELECT COUNT(*) FROM history_events WHERE kind = ?`, eventListed).Scan(&kept))
	if kept != 2 {
		t.Errorf("lignes d'origine gardées : %d", kept)
	}
}
