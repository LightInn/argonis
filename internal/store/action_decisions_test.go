package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/relevance"
)

// decisionPlan : l'hôte h1 et son geste des paquets système (openssl, faille HIGH corrigée).
func decisionPlan(t *testing.T) (*Store, Action) {
	t.Helper()
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "host:h1", []Pkg{
		{Ecosystem: "Debian:13", Name: "openssl", Version: "3.5.1-1", Location: "var/lib/dpkg/status"},
		{Ecosystem: "Debian:13", Name: "curl", Version: "8.0-1", Location: "var/lib/dpkg/status"},
	}, ""))
	must(t, st.SyncTargets(ctx, "h1", []Target{{ID: "h1/host", Kind: "host", Name: "h1", Source: "host:h1", State: "running"}}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-SSL", Severity: "HIGH", Score: 7.5, CVEs: []string{"CVE-SSL"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:13", "openssl", "3.5.1-1"}, []PkgVuln{{VulnID: "DEBIAN-SSL", Fixed: "3.5.1-2"}}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if len(plan.Actions) != 1 {
		t.Fatalf("un geste attendu : %+v", plan.Actions)
	}
	return st, plan.Actions[0]
}

// Un geste reporté sort des comptes et reste listé, décidé ; une faille de plus, pas plus
// pressante, ne change rien (le geste est dit changé) ; une faille exploitée en vrai fait tomber
// la décision.
func TestActionDecisionHoldsUntilMorePressing(t *testing.T) {
	ctx := context.Background()
	st, a := decisionPlan(t)
	if _, err := st.SetActionDecision(ctx, a.ID, StatusPostponed, "", time.Now().Add(-time.Hour)); !errors.Is(err, ErrInvalid) {
		t.Errorf("report dans le passé : %v", err)
	}
	if _, err := st.SetActionDecision(ctx, a.ID, StatusAccepted, "", time.Time{}); !errors.Is(err, ErrNote) {
		t.Errorf("risque accepté sans raison : %v", err)
	}
	if _, err := st.SetActionDecision(ctx, "host|inconnu", StatusInProgress, "", time.Time{}); !errors.Is(err, ErrNoAction) {
		t.Errorf("geste inconnu : %v", err)
	}
	_, err := st.SetActionDecision(ctx, a.ID, StatusPostponed, "fenêtre de maintenance", time.Now().Add(72*time.Hour))
	must(t, err)
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if len(plan.Actions) != 1 || !plan.Actions[0].Decided() || plan.Decided != 1 || plan.Useful() != 0 || plan.Fixable != 1 {
		t.Fatalf("geste reporté : %+v", plan)
	}
	if d := plan.Actions[0].Decision; d.Status != StatusPostponed || d.Note != "fenêtre de maintenance" || d.Changed || d.Until.IsZero() {
		t.Errorf("décision : %+v", d)
	}

	// Une faille de plus, même niveau : la décision tient, le geste a changé.
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-CURL", Severity: "HIGH", Score: 7.5, CVEs: []string{"CVE-CURL"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:13", "curl", "8.0-1"}, []PkgVuln{{VulnID: "DEBIAN-CURL", Fixed: "8.0-2"}}))
	plan, err = st.Actions(ctx, "", "")
	must(t, err)
	if d := plan.Actions[0].Decision; !plan.Actions[0].Decided() || !d.Changed {
		t.Errorf("faille de plus, pas plus pressante : %+v", d)
	}

	// Exploitée en vrai : la décision tombe, le geste redevient urgent.
	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-CURL"}}))
	plan, err = st.Actions(ctx, "", "")
	must(t, err)
	a = plan.Actions[0]
	if a.Decided() || a.Decision == nil || !a.Decision.Lapsed || a.Decision.Why == "" || !a.Urgent || plan.Decided != 0 || plan.Urgent != 1 {
		t.Errorf("geste plus pressant : %+v / %+v", a, a.Decision)
	}

	// Retirer la décision.
	_, err = st.SetActionDecision(ctx, a.ID, StatusOpen, "", time.Time{})
	must(t, err)
	plan, err = st.Actions(ctx, "", "")
	must(t, err)
	if plan.Actions[0].Decision != nil {
		t.Errorf("décision retirée : %+v", plan.Actions[0].Decision)
	}
}

// Un geste urgent mis « en cours » n'est plus urgent ; redécidé ensuite, il garde sa pression
// d'origine (la décision ne la lui fait pas oublier).
func TestActionDecisionOnUrgentGesture(t *testing.T) {
	ctx := context.Background()
	st, a := decisionPlan(t)
	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-SSL"}}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if !plan.Actions[0].Urgent {
		t.Fatalf("geste urgent attendu : %+v", plan.Actions[0])
	}
	_, err = st.SetActionDecision(ctx, a.ID, StatusInProgress, "", time.Time{})
	must(t, err)
	_, err = st.SetActionDecision(ctx, a.ID, StatusAccepted, "réseau isolé", time.Time{})
	must(t, err)
	plan, err = st.Actions(ctx, "", "")
	must(t, err)
	if a := plan.Actions[0]; !a.Decided() || a.Urgent || plan.Urgent != 0 || a.Decision.Status != StatusAccepted {
		t.Errorf("geste urgent décidé : %+v / %+v", a, a.Decision)
	}
}

// Le cas de l'échange : décidé avec une faille exploitée, celle-ci disparaît et une autre entre
// dans le catalogue KEV. Le nombre d'exploitées est le même, mais la faille est nouvelle : la
// décision tombe.
func TestActionDecisionLapsesOnSwappedExploited(t *testing.T) {
	ctx := context.Background()
	st, a := decisionPlan(t)
	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-SSL"}}))
	_, err := st.SetActionDecision(ctx, a.ID, StatusAccepted, "réseau isolé", time.Time{})
	must(t, err)
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-CURL", Severity: "HIGH", Score: 7.5, CVEs: []string{"CVE-CURL"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:13", "curl", "8.0-1"}, []PkgVuln{{VulnID: "DEBIAN-CURL", Fixed: "8.0-2"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:13", "openssl", "3.5.1-1"}, nil))
	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-CURL"}}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if len(plan.Actions) != 1 {
		t.Fatalf("un geste attendu : %+v", plan.Actions)
	}
	if a := plan.Actions[0]; a.Exploited != 1 || a.Decided() || !a.Decision.Lapsed || !strings.Contains(a.Decision.Why, "DEBIAN-CURL") || !a.Urgent {
		t.Errorf("faille exploitée échangée : %+v / %+v", a, a.Decision)
	}
}

// Un geste déjà urgent, risque accepté : une faille nouvelle, pertinente et urgente (sans être
// exploitée), fait tomber la décision et n'est jamais tue ; une faille de plus en dessous de
// l'urgence la laisse tenir, et elle est tue.
func TestActionDecisionNeverSilencesANewUrgentVuln(t *testing.T) {
	now := time.Now()
	decided := decisionRow{
		ActionDecision: ActionDecision{Status: StatusAccepted, Note: "réseau isolé", DecidedAt: now},
		vulns:          map[string]bool{"OLD": true}, urgent: true, level: 4,
	}
	old := &Finding{FindingVuln: &FindingVuln{VulnID: "OLD"}, Relevance: relevance.Relevant, Priority: 80}
	low := &Finding{FindingVuln: &FindingVuln{VulnID: "LOW"}, Relevance: relevance.Relevant, Priority: 40}
	hot := &Finding{FindingVuln: &FindingVuln{VulnID: "HOT"}, Relevance: relevance.Relevant, Priority: 85}

	a := Action{Urgent: true, Priority: 85, fixed: map[string]bool{"OLD": true, "LOW": true}, pressing: map[string]bool{"OLD": true}}
	if !a.applyDecision(decided, now) || a.Urgent || !a.Decision.Changed {
		t.Fatalf("faille de plus sous l'urgence : la décision tient : %+v", a.Decision)
	}
	if !a.Silences(old) || !a.Silences(low) || a.Silences(hot) {
		t.Errorf("Silences : ancienne %v, basse %v, urgente nouvelle %v", a.Silences(old), a.Silences(low), a.Silences(hot))
	}

	b := Action{Urgent: true, Priority: 85, fixed: map[string]bool{"OLD": true, "HOT": true}, pressing: map[string]bool{"OLD": true, "HOT": true}}
	if b.applyDecision(decided, now) || !b.Urgent || !strings.Contains(b.Decision.Why, "HOT") {
		t.Errorf("faille nouvelle urgente : la décision tombe : %+v", b.Decision)
	}
}
