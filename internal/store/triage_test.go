package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestTriage(t *testing.T) {
	ctx := context.Background()
	st := seedPriority(t)
	all, err := st.Findings(ctx, FindingFilter{})
	must(t, err)
	if len(all) != 3 {
		t.Fatalf("%d constats", len(all))
	}
	ov, _ := st.Overview(ctx)
	before := ov.Counts.Total()

	if err := st.SetTriage(ctx, "vps1/container:db", "DEBIAN-CVE-2026-0004", StatusFalsePositive, " ", time.Time{}); !errors.Is(err, ErrNote) {
		t.Errorf("faux positif sans justification : %v", err)
	}
	if err := st.SetTriage(ctx, "vps1/container:db", "X", "nimporte", "", time.Time{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("statut inconnu : %v", err)
	}
	if err := st.SetTriage(ctx, "inconnue", "X", StatusInProgress, "", time.Time{}); err == nil {
		t.Error("cible inconnue acceptée")
	}
	must(t, st.SetTriage(ctx, "vps1/container:db", "DEBIAN-CVE-2026-0004", StatusFalsePositive, "openssl non utilisé par postgres ici", time.Time{}))
	must(t, st.SetTriage(ctx, "vps1/container:web", "GHSA-low", StatusPostponed, "", time.Now().Add(48*time.Hour)))
	must(t, st.SetTriage(ctx, "vps1/container:web", "GHSA-kev", StatusInProgress, "", time.Time{}))

	open, _ := st.Findings(ctx, FindingFilter{})
	if len(open) != 1 || open[0].VulnID != "GHSA-kev" || open[0].Status != StatusInProgress {
		t.Errorf("visibles : %+v", open)
	}
	dis, _ := st.Findings(ctx, FindingFilter{Dismissed: true})
	if len(dis) != 2 {
		t.Errorf("écartées : %d", len(dis))
	}
	for _, f := range dis {
		if !f.Dismissed() || (f.VulnID == "DEBIAN-CVE-2026-0004" && f.Note == "") {
			t.Errorf("écartée : %+v", f)
		}
	}
	ov, _ = st.Overview(ctx)
	if ov.Counts.Total() != before-2 || ov.Dismissed != 2 {
		t.Errorf("compteurs : %d (avant %d), %d écartées", ov.Counts.Total(), before, ov.Dismissed)
	}

	// Report échu : la faille revient.
	_, err = st.db.ExecContext(t.Context(), `UPDATE triage SET until='2020-01-01T00:00:00Z' WHERE vuln_id='GHSA-low'`)
	must(t, err)
	if open, _ := st.Findings(ctx, FindingFilter{}); len(open) != 2 {
		t.Errorf("report échu non revenu : %d", len(open))
	}

	// Rouvrir, historique.
	must(t, st.SetTriage(ctx, "vps1/container:db", "DEBIAN-CVE-2026-0004", StatusOpen, "", time.Time{}))
	log, _ := st.TriageLog(ctx, "vps1/container:db", "DEBIAN-CVE-2026-0004")
	if len(log) != 2 || log[0].Status != StatusOpen || log[1].Note == "" {
		t.Errorf("historique : %+v", log)
	}

	// Constat suivi qui disparaît : listé comme corrigé.
	must(t, st.SetPackageVulns(ctx, PkgKey{"npm", "vite", "5"}, nil))
	res, _ := st.ResolvedTriage(ctx, WholeFleet)
	if len(res) != 1 || res[0].VulnID != "GHSA-kev" || res[0].Stage != StageDeployed {
		t.Errorf("corrigés : %+v", res)
	}

	// Un jour plus tard, la machine a envoyé un nouvel inventaire et la cible, inchangée, est
	// toujours là : la correction est vérifiée (même si la cible n'a pas été réécrite).
	_, err = st.db.ExecContext(ctx, `UPDATE triage SET updated_at=? WHERE vuln_id='GHSA-kev'`, time.Now().UTC().Add(-25*time.Hour).Format(time.RFC3339))
	must(t, err)
	_, err = st.db.ExecContext(ctx, `UPDATE targets SET last_seen=? WHERE id='vps1/container:web'`, time.Now().UTC().Add(-26*time.Hour).Format(time.RFC3339))
	must(t, err)
	must(t, st.TouchNode(ctx, "vps1", RolePrimary, "test", time.Hour, ""))
	if res, _ := st.ResolvedTriage(ctx, WholeFleet); len(res) != 1 || res[0].Stage != StageVerified {
		t.Errorf("corrigés, un jour plus tard : %+v", res)
	}
}

func TestCriticality(t *testing.T) {
	ctx := context.Background()
	st := seedPriority(t)
	prio := func() int {
		fs, _ := st.Findings(ctx, FindingFilter{VulnID: "DEBIAN-CVE-2026-0004"})
		return fs[0].Priority
	}
	base := prio()
	must(t, st.SetCriticality(ctx, "vps1/container:db", CriticalityHigh))
	if p := prio(); p != base+10 {
		t.Errorf("critique : %d, attendu %d", p, base+10)
	}
	must(t, st.SetCriticality(ctx, "vps1/container:db", CriticalityLow))
	if p := prio(); p != base-15 {
		t.Errorf("faible : %d", p)
	}
	if c, _ := st.Criticality(ctx, "vps1/container:db"); c != CriticalityLow {
		t.Errorf("criticité lue : %s", c)
	}
	must(t, st.SetCriticality(ctx, "vps1/container:db", CriticalityNormal))
	if p := prio(); p != base {
		t.Errorf("normale : %d", p)
	}
	if err := st.SetCriticality(ctx, "vps1/container:db", "max"); !errors.Is(err, ErrInvalid) {
		t.Errorf("valeur inconnue : %v", err)
	}
}

func TestOriginAutoAndOverride(t *testing.T) {
	if AutoOrigin("host", "", false) != OriginOwn || AutoOrigin("container", "me/app main abc", false) != OriginOwn || AutoOrigin("container", "", true) != OriginOwn || AutoOrigin("container", "", false) != OriginUsed {
		t.Fatal("détection automatique")
	}
	if originOf(OriginUsed, "host", "", false) != OriginUsed || originOf("", "container", "", false) != OriginUsed {
		t.Fatal("réglage manuel prioritaire")
	}
}
