package store

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/relevance"
)

// Issue 39 : le module principal de Grafana sans version (« (devel) ») ; CVE-2021-39226,
// exploitée (KEV) et corrigée en 7.5.11, sortait urgente à 79. Le constat reste, masqué avec sa
// raison, jamais urgent, et aucun geste ne la compte urgente.
func TestUnknownVersionNeverUrgent(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:grafana", []Pkg{
		{Ecosystem: "Go", Name: "github.com/grafana/grafana", Version: "(devel)", Location: "usr/share/grafana/bin/grafana"},
	}, ""))
	must(t, st.SyncTargets(ctx, "k1", []Target{
		{ID: "k1/pod:monitoring/grafana", Kind: "container", Name: "grafana", Image: "grafana/grafana", Source: "image:grafana", Own: true, Built: true, PublicPorts: []string{"3000/tcp"}},
	}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "GHSA-69j6-29vr-p3j9", Severity: "HIGH", Score: 7.5, CVEs: []string{"CVE-2021-39226"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Go", "github.com/grafana/grafana", "(devel)"}, []PkgVuln{{VulnID: "GHSA-69j6-29vr-p3j9", Fixed: "7.5.11"}}))
	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2021-39226"}}))
	fs, err := st.Findings(ctx, FindingFilter{})
	must(t, err)
	if len(fs) != 1 {
		t.Fatalf("le constat reste, masqué : %d", len(fs))
	}
	f := fs[0]
	if f.Relevance != relevance.Unlikely || len(f.Reasons) == 0 || f.Reasons[0].Code != "version_unknown" {
		t.Errorf("pertinence : %s %+v", f.Relevance, f.Reasons)
	}
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if plan.Urgent != 0 {
		t.Errorf("version non déterminée : jamais urgent (%d)", plan.Urgent)
	}
}

// Le masquage ne doit pas être muet : un geste d'entretien par image, jamais urgent, compte les
// failles non évaluées et les exploitées ; aucun geste ne propose « (devel) → 7.5.11 ». La fiche
// de la cible le montre.
func TestUnknownVersionGesture(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	bin := "usr/share/grafana/bin/grafana"
	must(t, st.ReplacePackages(ctx, "image:grafana", []Pkg{
		{Ecosystem: "Go", Name: "github.com/grafana/grafana", Version: "(devel)", Location: bin},
	}, ""))
	must(t, st.SyncTargets(ctx, "k1", []Target{
		{ID: "k1/pod:monitoring/grafana-0", Kind: "container", Name: "grafana-0", Image: "grafana/grafana:main", Source: "image:grafana"},
		{ID: "k1/pod:monitoring/grafana-1", Kind: "container", Name: "grafana-1", Image: "grafana/grafana:main", Source: "image:grafana"},
	}, ""))
	var pvs []PkgVuln
	for i, id := range []string{"GHSA-69j6-29vr-p3j9", "GHSA-8pjx-jj86-j47p", "GHSA-q3hx-3m6g-qcxw"} {
		must(t, st.UpsertVuln(ctx, Vuln{ID: id, Severity: "HIGH", Score: 7.5, CVEs: []string{"CVE-2021-3922" + strconv.Itoa(i)}}))
		pvs = append(pvs, PkgVuln{VulnID: id, Fixed: "7.5.11"})
	}
	must(t, st.SetPackageVulns(ctx, PkgKey{"Go", "github.com/grafana/grafana", "(devel)"}, pvs))
	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2021-39220"}}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if len(plan.Actions) != 1 {
		t.Fatalf("un seul geste attendu, celui de la version : %+v", plan.Actions)
	}
	a := plan.Actions[0]
	if a.Kind != ActVersion || a.Urgent || a.Fixes != 0 || len(a.Targets) != 2 {
		t.Errorf("geste : %s urgent=%v corrige=%d cibles=%d", a.Kind, a.Urgent, a.Fixes, len(a.Targets))
	}
	if a.Title != "Grafana : version non déterminée, 3 failles non évaluées dont 1 exploitée ailleurs" {
		t.Errorf("titre : %q", a.Title)
	}
	if len(a.Steps) < 2 || !strings.Contains(a.Steps[1], "org.opencontainers.image.version et org.opencontainers.image.source") || !strings.Contains(a.Steps[1], "nommer l'image comme le logiciel") {
		t.Errorf("étapes : %q", a.Steps)
	}
	p, err := st.Actions(ctx, "", "k1/pod:monitoring/grafana-1")
	must(t, err)
	if len(p.Actions) != 1 || p.Actions[0].Kind != ActVersion {
		t.Errorf("fiche de la cible : %+v", p.Actions)
	}
}

// Un binaire Go de la machine (pas d'image) : Argonis ne lit sa version nulle part ailleurs ;
// l'étape ne parle ni d'étiquette ni de tag.
func TestUnknownVersionGestureHost(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "host:mon1", []Pkg{
		{Ecosystem: "Go", Name: "github.com/grafana/grafana", Version: "(devel)", Location: "usr/sbin/grafana"},
	}, ""))
	must(t, st.SyncTargets(ctx, "mon1", []Target{{ID: "mon1/host", Kind: "host", Name: "mon1", Source: "host:mon1"}}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "GHSA-69j6-29vr-p3j9", Severity: "HIGH", Score: 7.5, CVEs: []string{"CVE-2021-39226"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Go", "github.com/grafana/grafana", "(devel)"}, []PkgVuln{{VulnID: "GHSA-69j6-29vr-p3j9", Fixed: "7.5.11"}}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if len(plan.Actions) != 1 || plan.Actions[0].Kind != ActVersion {
		t.Fatalf("geste attendu : %+v", plan.Actions)
	}
	steps := strings.Join(plan.Actions[0].Steps, " ")
	if strings.Contains(steps, "org.opencontainers") || strings.Contains(steps, "tag") || !strings.Contains(steps, "Argonis lit la version que porte le binaire") {
		t.Errorf("étapes d'un binaire de la machine : %q", plan.Actions[0].Steps)
	}
}
