package store

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

// Les nœuds eux-mêmes : Argonis installé sur chaque nœud k3s note le cluster sur la machine.
// Le k3s de tous les nœuds d'un cluster se met à jour par un seul geste, depuis la version du
// nœud le plus en retard ; la règle de dossier « cluster: » range les machines avec leurs pods.
func TestK3sNodesPerCluster(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	node := func(name, cluster, version string) {
		host := Target{ID: name + "/host", Node: name, Kind: KindHost, Name: name, Source: "host:" + name, Deploy: &report.Deploy{Cluster: cluster}}
		ts := []Target{host}
		if name == "srv1" {
			ts = append(ts, Target{
				ID: name + "/container:boutique/web", Node: name, Kind: KindContainer, Name: "boutique/web", Image: "nginx:1.25",
				Source: "image:nginx:1.25", Project: "boutique",
				Deploy: &report.Deploy{Runtime: report.RuntimeKube, Cluster: cluster, Namespace: "boutique", Workload: "Deployment/web", Container: "nginx"},
			})
		}
		must(t, st.SyncTargets(ctx, name, ts, ""))
		must(t, st.ReplaceServices(ctx, host.ID, []report.Service{{
			Name: "k3s", Version: version, VersionFrom: "binary", State: "running",
			Exe: "/var/lib/rancher/k3s/data/0a1b/bin/k3s", Listen: []string{"0.0.0.0:6443"},
		}}))
	}
	must(t, st.ReplacePackages(ctx, "image:nginx:1.25", nil, ""))
	node("srv1", "prod", "1.30.5")
	node("ag1", "prod", "1.30.5")
	node("ag2", "prod", "1.30.2")
	node("lab1", "lab", "1.33.1")
	// Une faille du NIST (k3s:k3s, réponse réelle) : rangée au même geste de cluster.
	node("old1", "vieux", "1.26.5+k3s1")
	node("old2", "vieux", "1.26.7+k3s1")
	// À jour avec sa révision : la dernière version amont 1.33.7 ne la dépasse pas.
	node("rev1", "rev", "1.33.7+k3s2")
	must(t, st.ReplaceCPE(ctx, "k3s:k3s", recorded(t, "nvd-k3s.json.gz", "k3s:k3s")))
	must(t, st.ReplaceEOL(ctx, map[string][]EOLCycle{"kubernetes": {
		{Cycle: "1.30", EOL: time.Date(2025, 6, 28, 0, 0, 0, 0, time.UTC), Latest: "1.30.14"},
		{Cycle: "1.33", Latest: "1.33.7"},
	}}))

	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	got := map[string]Action{}
	for _, a := range plan.Actions {
		if a.Kind == ActService {
			if _, dup := got[a.Project]; dup {
				t.Errorf("deux gestes pour %s", a.Project)
			}
			got[a.Project] = a
		}
	}
	if _, ok := got["rev"]; ok || len(got) != 3 {
		t.Fatalf("un geste par cluster en retard attendu (rev est à jour) : %+v", got)
	}
	prod := got["prod"]
	var nodes []string
	for _, tg := range prod.Targets {
		nodes = append(nodes, tg.Name)
	}
	slices.Sort(nodes)
	if !slices.Equal(nodes, []string{"ag1", "ag2", "srv1"}) || prod.From != "1.30.2" || !prod.Service.Migrate || prod.Command != "" {
		t.Fatalf("prod : %+v", prod)
	}
	if !strings.HasPrefix(prod.Title, "Migrer k3s 1.30 (plus maintenu depuis juin 2025) sur le cluster prod (3 nœuds)") {
		t.Errorf("titre : %q", prod.Title)
	}
	// La fiche de chaque nœud montre le geste de son cluster.
	for _, n := range []string{"srv1", "ag1", "ag2"} {
		if p, _ := st.Actions(ctx, "", n+"/host"); !slices.ContainsFunc(p.Actions, func(a Action) bool { return a.ID == prod.ID }) {
			t.Errorf("fiche de %s : le geste de k3s du cluster manque", n)
		}
	}
	steps := strings.Join(prod.Steps, " | ")
	for _, w := range []string{"nœuds du cluster prod : ag1, ag2, srv1", "La branche 1.30 de Kubernetes n'est plus maintenue depuis juin 2025 : k3s", "une branche à la fois", "serveurs (plan de contrôle) un par un, puis les agents", "INSTALL_K3S_VERSION"} {
		if !strings.Contains(steps, w) {
			t.Errorf("étapes sans %q : %s", w, steps)
		}
	}
	if lab := got["lab"]; lab.Title != "Mettre à jour k3s 1.33.1 → 1.33.7 sur le cluster lab" || !strings.Contains(strings.Join(lab.Steps, " "), "INSTALL_K3S_CHANNEL=v1.33 sh") {
		t.Errorf("lab : %q %v", lab.Title, lab.Steps)
	}

	old := got["vieux"]
	if old.Title != "Mettre à jour k3s 1.26.5+k3s1 → 1.26.8+k3s1 sur le cluster vieux (2 nœuds)" || !slices.Equal(old.Vulns, []string{"CVE-2023-32187"}) ||
		!strings.Contains(strings.Join(old.Steps, " "), "v1.26.8+k3s1 ou plus récente (curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION=v1.26.8+k3s1 sh") {
		t.Errorf("vieux : %q %v %v", old.Title, old.Vulns, old.Steps)
	}

	// Le dossier d'un cluster prend ses pods et ses machines.
	must(t, st.SetFleetRules(ctx, "prod=cluster:prod", ""))
	ov, err := st.Overview(WithFolder(ctx, "prod"))
	must(t, err)
	var in []string
	for _, tg := range ov.Targets {
		in = append(in, tg.ID)
	}
	slices.Sort(in)
	if want := []string{"ag1/host", "ag2/host", "srv1/container:boutique/web", "srv1/host"}; !slices.Equal(in, want) {
		t.Errorf("dossier prod : %v", in)
	}
	if c := NodeCluster(KindHost, &report.Deploy{Runtime: report.RuntimeIncusHost, Cluster: "lab"}); c != "lab" {
		t.Errorf("instance Incus nœud : %q", c)
	}
}

// Seul le serveur a Argonis : les agents, nommés par la liste des nœuds avec la version de leur
// kubelet, sont aussi à monter. La commande pose la version visée, connue.
func TestK3sAgentsWithoutArgonis(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	host := Target{ID: "srv-a/host", Node: "srv-a", Kind: KindHost, Name: "srv-a", Source: "host:srv-a", Deploy: &report.Deploy{Cluster: "banc"}}
	must(t, st.SyncTargets(ctx, "srv-a", []Target{host}, ""))
	must(t, st.ReplaceServices(ctx, host.ID, []report.Service{{Name: "k3s", Version: "1.33.1+k3s1", VersionFrom: "binary", State: "running", Exe: "/usr/local/bin/k3s"}}))
	must(t, st.TouchNode(ctx, "srv-a", RolePrimary, "test", time.Hour, ""))
	must(t, st.ReplaceKubeCoverage(ctx, "srv-a", &report.KubeCluster{
		Cluster: "banc", Node: "srv-a", Nodes: []string{"agent-a", "agent-b", "srv-a"},
		Versions: map[string]string{"agent-a": "v1.33.0+k3s1", "agent-b": "v1.33.1+k3s1", "srv-a": "v1.33.1+k3s1"},
	}))
	must(t, st.ReplaceEOL(ctx, map[string][]EOLCycle{"kubernetes": {{Cycle: "1.33", Latest: "1.33.7"}}}))

	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	k3s := byKind(plan, ActService)
	if len(k3s) != 1 || k3s[0].Title != "Mettre à jour k3s 1.33.1+k3s1 → 1.33.7 sur le cluster banc (3 nœuds)" {
		t.Fatalf("geste de k3s : %+v", k3s)
	}
	steps := strings.Join(k3s[0].Steps, " | ")
	for _, w := range []string{
		"k3s sur les nœuds du cluster banc : srv-a, agent-a (v1.33.0+k3s1, sans Argonis), agent-b (v1.33.1+k3s1, sans Argonis) ; version la plus ancienne : 1.33.0+k3s1, celle que la liste des nœuds donne",
		"en visant v1.33.7 ou plus récente, dans sa dernière révision k3s (+k3s1, +k3s2…) (curl -sfL https://get.k3s.io | INSTALL_K3S_CHANNEL=v1.33 sh -s",
	} {
		if !strings.Contains(steps, w) {
			t.Errorf("étapes sans %q :\n%s", w, steps)
		}
	}
}
