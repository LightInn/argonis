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
// plus récente. Nœuds de deux branches : la cible est la dernière de la plus récente, jamais une
// descente du serveur (« v1.34.6+k3s1 → v1.35.12+k3s1 », l'agent aligné d'abord). À jour, il n'y
// a pas de geste ; sans l'une des deux versions, le geste dit comment la donner, sans chiffre, en
// entretien, et ses failles ne vont dans aucun compte (ni corrigeables, ni en attente).
func TestBundledVersionFromNodes(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	distroCluster(t, st, "prod")

	// Aucune version : rien à compter, la façon de la donner.
	a, plan, ok := distroAction(t, st)
	if !ok || a.Title != "Donner la version de k3s du cluster prod : sans elle, Argonis ne peut pas évaluer coredns" ||
		a.Fixes != 0 || a.Urgent || a.Relevant != 0 || a.VersionCheck != CheckUnknown || plan.Fixable != 0 || plan.Waiting != 0 || plan.Open != 0 {
		t.Fatalf("sans version : %q fixes=%d urgent=%v fixable=%d waiting=%d open=%d", a.Title, a.Fixes, a.Urgent, plan.Fixable, plan.Waiting, plan.Open)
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
	a, plan, _ = distroAction(t, st)
	if a.Title != "k3s v1.34.6+k3s1 du cluster prod (2 nœuds) : dernière version publiée inconnue, Argonis ne peut pas évaluer coredns" || a.Fixes != 0 ||
		plan.Waiting != 0 || plan.WaitingExploited != 0 || plan.Fixable != 0 {
		t.Errorf("sans versions publiées : %q %d waiting=%d", a.Title, a.Fixes, plan.Waiting)
	}
	if steps := strings.Join(a.Steps, " "); !strings.Contains(steps, "Vérifier s'il existe une version plus récente") || !strings.Contains(steps, "INSTALL_K3S_CHANNEL=v1.35") {
		t.Errorf("étapes sans versions publiées : %s", steps)
	}

	// Une version plus récente : la cible est la dernière de la branche du serveur (1.35), pas
	// celle de l'agent en retard (1.34.13, qui descendrait le serveur).
	channels := func(latest134 string, checked time.Time) {
		t.Helper()
		must(t, st.SetDistroChannels(ctx, report.ManagerK3s, DistroChannels{
			Stable: "v1.37.4+k3s1", Branches: map[string]string{"1.34": latest134, "1.35": "v1.35.12+k3s1"}, Checked: checked,
		}))
	}
	channels("v1.34.13+k3s1", time.Now())
	a, plan, _ = distroAction(t, st)
	if a.Title != "Monter k3s v1.34.6+k3s1 → v1.35.12+k3s1 du cluster prod (2 nœuds) : corrige coredns (1 faille)" ||
		a.From != "v1.34.6+k3s1" || a.To != "v1.35.12+k3s1" || !a.UpTo || a.Fixes != 1 || a.VersionCheck != CheckNewer || plan.Fixable != 1 {
		t.Errorf("plus récente : %q %s→%s fixes=%d fixable=%d", a.Title, a.From, a.To, a.Fixes, plan.Fixable)
	}
	steps := strings.Join(a.Steps, " | ")
	for _, w := range []string{
		"k3s sur les nœuds du cluster prod : prod-agent (v1.34.6+k3s1), prod-srv (v1.35.0+k3s1) ; version la plus ancienne : v1.34.6+k3s1",
		"Aligner d'abord sur la branche 1.35 les nœuds en retard, une version mineure à la fois : prod-agent (v1.34.6+k3s1)",
		"Dernière version publiée de la branche 1.35 : v1.35.12+k3s1",
		"INSTALL_K3S_VERSION=v1.35.12+k3s1",
	} {
		if !strings.Contains(steps, w) {
			t.Errorf("étapes sans %q : %s", w, steps)
		}
	}
	if strings.Contains(steps, "rke2") || strings.Contains(steps, "v1.34.13") {
		t.Errorf("étapes : %s", steps)
	}

	// Lues il y a quatre jours (lecture coupée depuis) : elles ne disent plus la dernière.
	channels("v1.34.13+k3s1", time.Now().Add(-4*24*time.Hour))
	if a, _, _ = distroAction(t, st); a.Fixes != 0 || a.VersionCheck != CheckUnknown {
		t.Errorf("versions publiées périmées : %q", a.Title)
	}

	// Le serveur en retard dans sa branche, l'agent à la dernière de la branche d'avant : le
	// serveur peut monter, le geste reste.
	channels("v1.34.13+k3s1", time.Now())
	cov.Versions["prod-agent"] = "v1.34.13+k3s1"
	must(t, st.ReplaceKubeCoverage(ctx, "prod", cov))
	if a, plan, ok = distroAction(t, st); !ok || a.To != "v1.35.12+k3s1" || plan.Fixable != 1 {
		t.Errorf("serveur en retard : %q fixable=%d waiting=%d", a.Title, plan.Fixable, plan.Waiting)
	}

	// Tous les nœuds à la dernière de la branche : pas de geste, la faille attend un correctif.
	cov.Versions["prod-agent"], cov.Versions["prod-srv"] = "v1.35.12+k3s1", "v1.35.12+k3s1"
	must(t, st.ReplaceKubeCoverage(ctx, "prod", cov))
	if a, plan, ok = distroAction(t, st); ok || plan.Fixable != 0 || plan.Waiting != 1 {
		t.Errorf("à jour : %q fixable=%d waiting=%d", a.Title, plan.Fixable, plan.Waiting)
	}

	// Un nœud en avance sur le canal lu (version sortie depuis) : la cible est la sienne, aucun
	// nœud ne descend.
	cov.Versions["prod-agent"], cov.Versions["prod-srv"] = "v1.35.2+k3s1", "v1.35.13+k3s1"
	must(t, st.ReplaceKubeCoverage(ctx, "prod", cov))
	a, _, ok = distroAction(t, st)
	if steps := strings.Join(a.Steps, " | "); !ok || a.To != "v1.35.13+k3s1" || !strings.Contains(steps, "INSTALL_K3S_VERSION=v1.35.13+k3s1") ||
		strings.Contains(steps, "INSTALL_K3S_VERSION=v1.35.12") || !strings.Contains(steps, "prod-srv a déjà v1.35.13+k3s1") {
		t.Errorf("nœud en avance : %q %s", a.Title, steps)
	}
	// Une préversion plus récente que le canal n'est pas la cible du cluster.
	cov.Versions["prod-srv"] = "v1.35.13-rc1+k3s1"
	must(t, st.ReplaceKubeCoverage(ctx, "prod", cov))
	if a, _, ok = distroAction(t, st); !ok || a.To != "v1.35.12+k3s1" {
		t.Errorf("préversion en avance : %q", a.Title)
	}
	cov.Versions["prod-agent"], cov.Versions["prod-srv"] = "v1.35.13+k3s1", "v1.35.13+k3s1"
	must(t, st.ReplaceKubeCoverage(ctx, "prod", cov))
	if a, _, ok = distroAction(t, st); ok {
		t.Errorf("tous en avance sur le canal : à jour, pas de geste : %q", a.Title)
	}

	// Une préversion se compare à la version qu'elle précède.
	cov.Versions["prod-agent"], cov.Versions["prod-srv"] = "v1.35.0-rc1+k3s1", "v1.35.0-rc1+k3s1"
	must(t, st.ReplaceKubeCoverage(ctx, "prod", cov))
	if a, _, ok = distroAction(t, st); !ok || a.To != "v1.35.12+k3s1" || a.Fixes != 1 {
		t.Errorf("préversion : %q", a.Title)
	}

	// Une version illisible n'est pas « à jour » : le geste n'est pas évalué.
	cov.Versions["prod-agent"], cov.Versions["prod-srv"] = "v1.35.x+k3s1", "v1.35.x+k3s1"
	must(t, st.ReplaceKubeCoverage(ctx, "prod", cov))
	if a, plan, ok = distroAction(t, st); !ok || a.VersionCheck != CheckUnknown || a.Fixes != 0 || plan.Waiting != 0 ||
		a.Title != "k3s v1.35.x+k3s1 du cluster prod (2 nœuds) : version illisible, Argonis ne peut pas évaluer coredns" {
		t.Errorf("version illisible : %q waiting=%d", a.Title, plan.Waiting)
	}
}

// Une branche qui n'est plus suivie (k3s ne suit que les trois dernières) : sa dernière version
// ne prouve rien. Le geste reste, vers la première branche suivie, une version mineure à la fois,
// sans commande qui en saute plusieurs. Une branche sans canal n'est pas visée par le canal stable.
func TestBundledVersionEndOfLife(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	distroCluster(t, st, "prod")
	must(t, st.SetDistroChannels(ctx, report.ManagerK3s, DistroChannels{
		Stable: "v1.37.4+k3s1", Checked: time.Now(),
		Branches: map[string]string{"1.28": "v1.28.15+k3s1", "1.35": "v1.35.12+k3s1", "1.36": "v1.36.6+k3s1", "1.37": "v1.37.4+k3s1"},
	}))
	for _, v := range []string{"v1.28.10+k3s1", "v1.28.15+k3s1"} {
		must(t, st.ReplaceKubeCoverage(ctx, "prod", &report.KubeCluster{Cluster: "prod", Nodes: []string{"p1"}, Versions: map[string]string{"p1": v}}))
		a, _, ok := distroAction(t, st)
		if !ok || a.From != v || a.To != "v1.35.12+k3s1" || a.VersionCheck != CheckNewer ||
			a.Title != "Monter k3s "+v+" → v1.35.12+k3s1 du cluster prod, une version mineure à la fois (branche 1.28 plus suivie) : corrige coredns (1 faille)" {
			t.Errorf("fin de vie depuis %s : %q %s→%s", v, a.Title, a.From, a.To)
			continue
		}
		steps := strings.Join(a.Steps, " | ")
		if !strings.Contains(steps, "1.29, 1.30, 1.31, 1.32, 1.33, 1.34 puis 1.35") || !strings.Contains(steps, "INSTALL_K3S_CHANNEL=v<branche>") ||
			strings.Contains(steps, "INSTALL_K3S_VERSION=") || strings.Contains(steps, "branche 1.28 :") || strings.Contains(steps, "v1.37.4") {
			t.Errorf("étapes de fin de vie : %s", steps)
		}
	}
	// 1.36 suivie mais sans canal lu : pas de saut vers le canal stable, le geste n'est pas évalué.
	must(t, st.SetDistroChannels(ctx, report.ManagerK3s, DistroChannels{
		Stable: "v1.37.4+k3s1", Checked: time.Now(), Branches: map[string]string{"1.35": "v1.35.12+k3s1", "1.37": "v1.37.4+k3s1"},
	}))
	must(t, st.ReplaceKubeCoverage(ctx, "prod", &report.KubeCluster{Cluster: "prod", Nodes: []string{"p1"}, Versions: map[string]string{"p1": "v1.36.1+k3s1"}}))
	if a, _, _ := distroAction(t, st); a.VersionCheck != CheckUnknown || a.Fixes != 0 || strings.Contains(strings.Join(a.Steps, " "), "v1.37.4") {
		t.Errorf("branche sans canal : %q %v", a.Title, a.Steps)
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
