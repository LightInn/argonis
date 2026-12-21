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

// Un geste reporté sort des comptes et reste listé, décidé. La décision vaut pour le geste tel
// qu'il était : une faille qui en sort la laisse tenir (le geste est dit changé) ; une faille qui
// y entre, même peu grave, une cible qui devient exposée ou une faille qui devient exploitée en
// vrai la font tomber.
func TestActionDecisionHoldsUntilTheGestureChanges(t *testing.T) {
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
	if _, err := st.SetActionDecision(ctx, a.ID, StatusFalsePositive, "x", time.Time{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("faux positif sur un geste : %v", err)
	}
	decide := func(status, note string, until time.Time) {
		t.Helper()
		_, err := st.SetActionDecision(ctx, a.ID, status, note, until)
		must(t, err)
	}
	actions := func() (ActionPlan, *Action) {
		t.Helper()
		plan, err := st.Actions(ctx, "", "")
		must(t, err)
		if len(plan.Actions) != 1 {
			t.Fatalf("un geste attendu : %+v", plan.Actions)
		}
		return plan, &plan.Actions[0]
	}
	lapsed := func(step, why string) {
		t.Helper()
		plan, a := actions()
		if a.Decided() || a.Decision == nil || !a.Decision.Lapsed || !strings.Contains(a.Decision.Why, why) || plan.Decided != 0 || plan.Useful() != 1 {
			t.Errorf("%s : la décision tombe (%q attendu) : %+v", step, why, a.Decision)
		}
	}

	decide(StatusPostponed, "fenêtre de maintenance", time.Now().Add(72*time.Hour))
	plan, got := actions()
	if !got.Decided() || plan.Decided != 1 || plan.Useful() != 0 || plan.Fixable != 1 {
		t.Fatalf("geste reporté : %+v", plan)
	}
	if d := got.Decision; d.Status != StatusPostponed || d.Note != "fenêtre de maintenance" || d.Changed || d.Until.IsZero() {
		t.Errorf("décision : %+v", d)
	}

	// Une faille de plus, au même niveau, sans être exploitée : le geste n'est plus celui décidé.
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-CURL", Severity: "HIGH", Score: 7.5, CVEs: []string{"CVE-CURL"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:13", "curl", "8.0-1"}, []PkgVuln{{VulnID: "DEBIAN-CURL", Fixed: "8.0-2"}}))
	lapsed("faille entrée", "DEBIAN-CURL est entrée")

	// Redécidé, puis la faille en sort : la décision tient, le geste a changé.
	decide(StatusAccepted, "réseau isolé", time.Time{})
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:13", "curl", "8.0-1"}, nil))
	if _, got := actions(); !got.Decided() || !got.Decision.Changed {
		t.Errorf("faille sortie : la décision tient : %+v", got.Decision)
	}

	// La cible devient exposée (sans que le niveau du geste change).
	decide(StatusAccepted, "réseau isolé", time.Time{})
	must(t, st.SyncTargets(ctx, "h1", []Target{{ID: "h1/host", Kind: "host", Name: "h1", Source: "host:h1", State: "running", PublicPorts: []string{"443/tcp"}}}, ""))
	lapsed("cible exposée", "h1 est exposée")

	// Une de ses failles devient exploitée en vrai.
	decide(StatusAccepted, "réseau isolé", time.Time{})
	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-SSL"}}))
	lapsed("faille exploitée", "DEBIAN-SSL est exploitée")
	if _, got := actions(); !got.Urgent {
		t.Errorf("la décision tombée, le geste redevient urgent : %+v", got)
	}

	// Retirer la décision.
	decide(StatusOpen, "", time.Time{})
	if _, got := actions(); got.Decision != nil {
		t.Errorf("décision retirée : %+v", got.Decision)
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

// Ce qu'une décision tait : seulement les failles que le geste corrigeait le jour de la décision.
// Une faille nouvelle, même peu grave, la fait tomber et n'est jamais tue.
func TestActionDecisionNeverSilencesANewVuln(t *testing.T) {
	now := time.Now()
	decided := decisionRow{
		ActionDecision: ActionDecision{Status: StatusAccepted, Note: "réseau isolé", DecidedAt: now},
		vulns:          map[string]bool{"OLD": true}, urgent: true, level: 4,
	}
	old := &Finding{FindingVuln: &FindingVuln{VulnID: "OLD"}, Relevance: relevance.Relevant, Priority: 80}
	low := &Finding{FindingVuln: &FindingVuln{VulnID: "LOW"}, Relevance: relevance.Relevant, Priority: 20}

	a := Action{Urgent: true, Priority: 85, fixed: map[string]bool{"OLD": true}}
	if !a.applyDecision(decided, now) || a.Urgent || a.Decision.Changed {
		t.Fatalf("geste inchangé : la décision tient : %+v", a.Decision)
	}
	if !a.Silences(old) || a.Silences(low) {
		t.Errorf("Silences : ancienne %v, nouvelle %v", a.Silences(old), a.Silences(low))
	}
	for name, b := range map[string]Action{
		"LOW est entrée":          {Urgent: true, Priority: 85, fixed: map[string]bool{"OLD": true, "LOW": true}},
		"OLD est exploit":         {Urgent: true, Priority: 85, fixed: map[string]bool{"OLD": true}, kevs: map[string]bool{"OLD": true}},
		"OLD est devenue urgente": {Urgent: true, Priority: 85, fixed: map[string]bool{"OLD": true}, urgentVulns: map[string]bool{"OLD": true}},
		"t1 est exposée":          {Urgent: true, Priority: 85, fixed: map[string]bool{"OLD": true}, exposedTargets: map[string]bool{"t1": true}, Targets: []ActionTarget{{ID: "t1", Name: "t1"}}},
	} {
		if b.applyDecision(decided, now) || !b.Urgent || !strings.Contains(b.Decision.Why, name) || b.Silences(old) {
			t.Errorf("%s : la décision tombe : %+v", name, b.Decision)
		}
	}
}

// Une faille déjà dans le geste qui devient exploitée en vrai après la décision la fait tomber,
// même quand le nombre d'exploitées ne change pas : décidé avec SSL exploitée et CURL non, SSL
// est corrigée, puis CURL entre dans le catalogue KEV.
func TestActionDecisionLapsesWhenAListedVulnBecomesExploited(t *testing.T) {
	ctx := context.Background()
	st, a := decisionPlan(t)
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-CURL", Severity: "HIGH", Score: 7.5, CVEs: []string{"CVE-CURL"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:13", "curl", "8.0-1"}, []PkgVuln{{VulnID: "DEBIAN-CURL", Fixed: "8.0-2"}}))
	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-SSL"}}))
	_, err := st.SetActionDecision(ctx, a.ID, StatusAccepted, "réseau isolé", time.Time{})
	must(t, err)
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:13", "openssl", "3.5.1-1"}, nil))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if got := plan.Actions[0]; !got.Decided() || !got.Decision.Changed {
		t.Fatalf("SSL corrigée : la décision tient : %+v", got.Decision)
	}
	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-CURL"}}))
	plan, err = st.Actions(ctx, "", "")
	must(t, err)
	got := plan.Actions[0]
	if got.Exploited != 1 || got.Decided() || !strings.Contains(got.Decision.Why, "DEBIAN-CURL est exploitée") || !got.Urgent {
		t.Errorf("CURL exploitée : la décision tombe : %+v / %+v", got, got.Decision)
	}
	f := &Finding{FindingVuln: &FindingVuln{VulnID: "DEBIAN-CURL"}, Relevance: relevance.Relevant, Priority: 80}
	if got.Silences(f) {
		t.Error("CURL exploitée ne doit pas être tue")
	}
}

// Un geste qui corrige aussi une faille non pertinente : juste après la décision, il n'est pas dit
// changé (la faille est gardée par la décision comme dans le geste, pertinente ou non) ; il l'est
// quand la faille en sort.
func TestActionDecisionNotChangedByANoiseVuln(t *testing.T) {
	now := time.Now()
	a := Action{fixed: map[string]bool{"REL": true, "NOISE": false}}
	d := decisionRow{
		ActionDecision: ActionDecision{Status: StatusInProgress, DecidedAt: now},
		vulns:          lineSet(lines(a.fixed)), level: levelRank(PriorityLevel(a.Priority)),
	}
	if !a.applyDecision(d, now) || a.Decision.Changed {
		t.Fatalf("faille non pertinente : ni tombée ni changée : %+v", a.Decision)
	}
	if !a.Silences(&Finding{FindingVuln: &FindingVuln{VulnID: "NOISE"}}) {
		t.Error("la faille non pertinente gardée par la décision est tue")
	}
	b := Action{fixed: map[string]bool{"REL": true}}
	if !b.applyDecision(d, now) || !b.Decision.Changed {
		t.Errorf("faille sortie : la décision tient, le geste est dit changé : %+v", b.Decision)
	}
}
