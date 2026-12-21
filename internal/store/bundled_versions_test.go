package store

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

// distroCluster : un cluster lu par le chart seul (aucun nœud n'envoie son k3s), son coredns
// vulnérable (GO-1, corrigée en amont).
func distroCluster(t *testing.T, st *Store, cluster string) {
	t.Helper()
	ctx := context.Background()
	src := "image:rancher/mirrored-coredns-coredns:1.12.1"
	must(t, st.ReplacePackages(ctx, src, []Pkg{{Ecosystem: "Go", Name: "golang.org/x/net", Version: "0.36.0", Location: "coredns"}}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "GO-1", Severity: "HIGH", Score: 7.5}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Go", "golang.org/x/net", "0.36.0"}, []PkgVuln{{VulnID: "GO-1", Fixed: "0.38.0"}}))
	d := &report.Deploy{Runtime: report.RuntimeKube, Container: "c", Cluster: cluster, Manager: report.ManagerK3s, Release: "coredns", Namespace: "kube-system", Workload: "Deployment/coredns"}
	must(t, st.SyncTargets(ctx, cluster, []Target{{ID: cluster + "/container:kube-system/coredns", Node: cluster, Kind: KindContainer, Name: "kube-system/coredns", Image: "rancher/mirrored-coredns-coredns:1.12.1", Source: src, Deploy: d}}, ""))
	must(t, st.TouchNode(ctx, cluster, RolePrimary, "test", time.Hour, ""))
}

func distroAction(t *testing.T, st *Store) (Action, ActionPlan, bool) {
	t.Helper()
	plan, err := st.Actions(context.Background(), "", "")
	must(t, err)
	for _, a := range plan.Actions {
		if strings.Contains(a.Title, "k3s") {
			return a, plan, true
		}
	}
	return Action{}, plan, false
}

// Le chart seul lit le cluster (issue 42). Le geste de k3s ne compte de failles corrigées que si
// la version de ses nœuds (kubelet) et la dernière de leur branche sont connues, et qu'elle est
// plus récente : « v1.34.6+k3s1 → v1.34.13+k3s1 ». À jour, il n'y a pas de geste ; sans l'une des
// deux versions, le geste dit comment la donner, sans chiffre, en entretien.
func TestBundledVersionFromNodes(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	distroCluster(t, st, "prod")

	// Aucune version : rien à compter, la façon de la donner.
	a, plan, ok := distroAction(t, st)
	if !ok || a.Title != "Donner la version de k3s du cluster prod : sans elle, Argonis ne peut pas évaluer coredns" ||
		a.Fixes != 0 || a.Urgent || a.Relevant != 0 || a.VersionCheck != CheckUnknown || plan.Fixable != 0 || plan.Waiting != 1 {
		t.Fatalf("sans version : %q fixes=%d urgent=%v fixable=%d waiting=%d", a.Title, a.Fixes, a.Urgent, plan.Fixable, plan.Waiting)
	}
	if steps := strings.Join(a.Steps, " "); !strings.Contains(steps, "liste des nœuds") || !strings.Contains(steps, "kubectl get nodes") || strings.Contains(steps, "(1 faille)") {
		t.Errorf("étapes sans version : %s", steps)
	}

	// Version des nœuds connue, versions publiées jamais lues : toujours pas de chiffre.
	cov := &report.KubeCluster{
		Cluster: "prod", Nodes: []string{"prod-srv", "prod-agent", "autre"},
		Versions: map[string]string{"prod-srv": "v1.35.0+k3s1", "prod-agent": "v1.34.6+k3s1", "autre": "v1.33.0+rke2r1"},
	}
	must(t, st.ReplaceKubeCoverage(ctx, "prod", cov))
	a, _, _ = distroAction(t, st)
	if a.Title != "k3s v1.34.6+k3s1 du cluster prod (2 nœuds) : dernière version publiée inconnue, Argonis ne peut pas évaluer coredns" || a.Fixes != 0 {
		t.Errorf("sans versions publiées : %q %d", a.Title, a.Fixes)
	}
	if steps := strings.Join(a.Steps, " "); !strings.Contains(steps, "Vérifier s'il existe une version plus récente") || !strings.Contains(steps, "INSTALL_K3S_CHANNEL=v1.34") {
		t.Errorf("étapes sans versions publiées : %s", steps)
	}

	// Une version plus récente dans la branche : le geste, de la version en place à la cible.
	channels := func(latest134 string, checked time.Time) {
		t.Helper()
		must(t, st.SetDistroChannels(ctx, report.ManagerK3s, DistroChannels{
			Stable: "v1.37.4+k3s1", Branches: map[string]string{"1.34": latest134, "1.35": "v1.35.12+k3s1"}, Checked: checked,
		}))
	}
	channels("v1.34.13+k3s1", time.Now())
	a, plan, _ = distroAction(t, st)
	if a.Title != "Monter k3s v1.34.6+k3s1 → v1.34.13+k3s1 du cluster prod (2 nœuds) : corrige coredns (1 faille)" ||
		a.From != "v1.34.6+k3s1" || a.To != "v1.34.13+k3s1" || !a.UpTo || a.Fixes != 1 || a.VersionCheck != CheckNewer || plan.Fixable != 1 {
		t.Errorf("plus récente : %q %s→%s fixes=%d fixable=%d", a.Title, a.From, a.To, a.Fixes, plan.Fixable)
	}
	steps := strings.Join(a.Steps, " | ")
	for _, w := range []string{
		"k3s sur les nœuds du cluster prod : prod-agent (v1.34.6+k3s1), prod-srv (v1.35.0+k3s1) ; version la plus ancienne : v1.34.6+k3s1",
		"Dernière version publiée de la branche 1.34 : v1.34.13+k3s1",
		"INSTALL_K3S_VERSION=v1.34.13+k3s1",
	} {
		if !strings.Contains(steps, w) {
			t.Errorf("étapes sans %q : %s", w, steps)
		}
	}
	if strings.Contains(steps, "rke2") {
		t.Errorf("étapes : %s", steps)
	}

	// Lues il y a quatre jours (lecture coupée depuis) : elles ne disent plus la dernière.
	channels("v1.34.13+k3s1", time.Now().Add(-4*24*time.Hour))
	if a, _, _ = distroAction(t, st); a.Fixes != 0 || a.VersionCheck != CheckUnknown {
		t.Errorf("versions publiées périmées : %q", a.Title)
	}

	// À jour dans sa branche : pas de geste, la faille attend un correctif.
	channels("v1.34.6+k3s1", time.Now())
	if a, plan, ok = distroAction(t, st); ok || plan.Fixable != 0 || plan.Waiting != 1 {
		t.Errorf("à jour : %q fixable=%d waiting=%d", a.Title, plan.Fixable, plan.Waiting)
	}
}

// Plusieurs clusters à la même version et à la même cible : un seul geste. Une décision prise
// dessus ne vaut plus quand une version plus récente paraît.
func TestBundledVersionGrouped(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	for _, c := range []string{"prod", "preprod", "lab"} {
		distroCluster(t, st, c)
		v := "v1.35.0+k3s1"
		if c == "lab" {
			v = "v1.35.12+k3s1"
		}
		must(t, st.ReplaceKubeCoverage(ctx, c, &report.KubeCluster{Cluster: c, Nodes: []string{c + "-1"}, Versions: map[string]string{c + "-1": v}}))
	}
	publish := func(latest string) {
		t.Helper()
		must(t, st.SetDistroChannels(ctx, report.ManagerK3s, DistroChannels{Stable: latest, Branches: map[string]string{"1.35": latest}, Checked: time.Now()}))
	}
	publish("v1.35.12+k3s1")
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	var k3s []Action
	for _, a := range plan.Actions {
		if strings.Contains(a.Title, "k3s") {
			k3s = append(k3s, a)
		}
	}
	if len(k3s) != 1 || k3s[0].Title != "Monter k3s v1.35.0+k3s1 → v1.35.12+k3s1 des clusters preprod et prod : corrige coredns (1 faille)" || len(k3s[0].Targets) != 2 {
		t.Fatalf("gestes de k3s : %+v", k3s)
	}
	a := k3s[0]
	if steps := strings.Join(a.Steps, " "); !strings.Contains(steps, "preprod : preprod-1 (v1.35.0+k3s1) ; prod : prod-1 (v1.35.0+k3s1)") {
		t.Errorf("étapes : %s", steps)
	}
	if p, _ := st.Actions(ctx, "", "preprod/container:kube-system/coredns"); len(p.Actions) == 0 {
		t.Error("la fiche d'un des clusters ne montre pas le geste commun")
	}

	// Reporté : il ne compte plus. La version suivante paraît : un autre geste, à décider.
	if _, err := st.SetActionDecision(ctx, a.ID, StatusPostponed, "fenêtre de maintenance en janvier", time.Now().Add(30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if b, _, _ := distroAction(t, st); !b.Decided() {
		t.Fatalf("décision : %+v", b.Decision)
	}
	publish("v1.35.13+k3s1")
	plan, err = st.Actions(ctx, "", "")
	must(t, err)
	// lab, à jour jusque-là, a désormais son geste : il n'est pas à la même version que les autres.
	var titles []string
	for _, b := range plan.Actions {
		if strings.Contains(b.Title, "k3s") {
			titles = append(titles, b.Title)
			if b.Decided() {
				t.Errorf("décision gardée après la version suivante : %q", b.Title)
			}
		}
	}
	if want := []string{
		"Monter k3s v1.35.0+k3s1 → v1.35.13+k3s1 des clusters preprod et prod : corrige coredns (1 faille)",
		"Monter k3s v1.35.12+k3s1 → v1.35.13+k3s1 du cluster lab : corrige coredns (1 faille)",
	}; !slices.Equal(slices.Sorted(slices.Values(titles)), want) {
		t.Errorf("après la version suivante : %q", titles)
	}
}

// Un seul cluster : la décision garde la version visée, et tombe quand une plus récente paraît.
func TestBundledDecisionReopens(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	distroCluster(t, st, "prod")
	must(t, st.ReplaceKubeCoverage(ctx, "prod", &report.KubeCluster{Cluster: "prod", Nodes: []string{"p1"}, Versions: map[string]string{"p1": "v1.35.0+k3s1"}}))
	must(t, st.SetDistroChannels(ctx, report.ManagerK3s, DistroChannels{Stable: "v1.35.12+k3s1", Branches: map[string]string{"1.35": "v1.35.12+k3s1"}, Checked: time.Now()}))
	a, _, _ := distroAction(t, st)
	if _, err := st.SetActionDecision(ctx, a.ID, StatusAccepted, "cluster de test, monté au trimestre", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if a, _, _ = distroAction(t, st); !a.Decided() {
		t.Fatalf("décision : %+v", a.Decision)
	}
	must(t, st.SetDistroChannels(ctx, report.ManagerK3s, DistroChannels{Stable: "v1.35.13+k3s1", Branches: map[string]string{"1.35": "v1.35.13+k3s1"}, Checked: time.Now()}))
	a, _, _ = distroAction(t, st)
	if a.Decided() || a.Decision == nil || a.Decision.Why != "v1.35.13+k3s1 est publiée depuis la décision" {
		t.Errorf("après la version suivante : %+v", a.Decision)
	}
}
