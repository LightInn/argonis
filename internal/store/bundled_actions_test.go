package store

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// Les composants de k3s (coredns, traefik…) et de RKE2 se corrigent en montant la distribution :
// leurs failles se rangent sous le geste de k3s du cluster, et ne forment plus de geste d'image
// ou de chart. Une image de rancher/ hors de kube-system, ou un chart à vous dans kube-system,
// garde son geste.
func TestBundledComponents(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	type pod struct {
		node, name, image string
		d                 report.Deploy
	}
	pods := []pod{
		// Marqués par le collecteur (Addon de k3s), et un rapport plus ancien reconnu à son chart.
		{"srv1", "kube-system/coredns", "rancher/mirrored-coredns-coredns:1.12.1", report.Deploy{Manager: report.ManagerK3s, Release: "coredns", Namespace: "kube-system", Workload: "Deployment/coredns"}},
		{"ag1", "kube-system/coredns", "rancher/mirrored-coredns-coredns:1.12.1", report.Deploy{Manager: report.ManagerK3s, Release: "coredns", Namespace: "kube-system", Workload: "Deployment/coredns"}},
		{"srv1", "kube-system/traefik", "rancher/mirrored-library-traefik:3.3.6", report.Deploy{Manager: report.ManagerHelm, Release: "traefik", Chart: "traefik", ChartVersion: "34.2.1_up34.2.0", Namespace: "kube-system", Workload: "Deployment/traefik"}},
		// Rapport plus ancien d'un agent, reconnu à sa seule image : le service k3s du nœud le corrobore.
		{"ag1", "kube-system/metrics-server", "rancher/mirrored-metrics-server:v0.7.2", report.Deploy{Manager: report.ManagerKubectl, Namespace: "kube-system", Workload: "Deployment/metrics-server"}},
		// RKE1 (ou un cluster créé par Rancher) : les mêmes images mirrored-* par kubectl, sans k3s
		// nulle part. Ni k3s à installer, ni composant : leurs gestes d'image restent.
		{"rk1", "kube-system/coredns", "rancher/mirrored-coredns-coredns:1.10.1", report.Deploy{Manager: report.ManagerKubectl, Namespace: "kube-system", Workload: "Deployment/coredns", Cluster: "rke1"}},
		{"rk1", "kube-system/calico-node", "rancher/mirrored-calico-node:v3.26.1", report.Deploy{Manager: report.ManagerKubectl, Namespace: "kube-system", Workload: "DaemonSet/calico-node", Cluster: "rke1"}},
		// À vous : un chart dans kube-system, une image de rancher/ ailleurs.
		{"srv1", "kube-system/cert-manager", "quay.io/jetstack/cert-manager-controller:v1.15.0", report.Deploy{Manager: report.ManagerHelm, Release: "cert-manager", Chart: "cert-manager", ChartVersion: "v1.15.0", Namespace: "kube-system", Workload: "Deployment/cert-manager"}},
		{"srv1", "outils/pause", "rancher/mirrored-pause:3.6", report.Deploy{Manager: report.ManagerKubectl, Namespace: "outils", Workload: "Deployment/pause"}},
		// RKE2, lu par le chart : aucun nœud n'envoie son inventaire.
		{"r2", "kube-system/rke2-ingress-nginx", "rancher/nginx-ingress-controller:v1.12.1", report.Deploy{Manager: report.ManagerHelm, Release: "rke2-ingress-nginx", Chart: "rke2-ingress-nginx", ChartVersion: "4.12.101", Namespace: "kube-system", Workload: "DaemonSet/rke2-ingress-nginx-controller", Cluster: "r2"}},
	}
	vuln := func(image, pkg, id string) {
		src := "image:" + image
		must(t, st.ReplacePackages(ctx, src, []Pkg{{Ecosystem: "Go", Name: pkg, Version: "0.36.0", Location: "usr/bin/x"}}, ""))
		must(t, st.UpsertVuln(ctx, Vuln{ID: id, Severity: "HIGH", Score: 7.5}))
		must(t, st.SetPackageVulns(ctx, PkgKey{"Go", pkg, "0.36.0"}, []PkgVuln{{VulnID: id, Fixed: "0.38.0"}}))
	}
	byNode := map[string][]Target{}
	for i, p := range pods {
		d := p.d
		d.Runtime, d.Container = report.RuntimeKube, "c"
		if d.Cluster == "" {
			d.Cluster = "prod"
		}
		vuln(p.image, "golang.org/x/m"+string(rune('a'+i)), "GO-"+string(rune('A'+i)))
		byNode[p.node] = append(byNode[p.node], Target{ID: p.node + "/container:" + p.name, Node: p.node, Kind: KindContainer, Name: p.name, Image: p.image, Source: "image:" + p.image, Deploy: &d})
	}
	// Les nœuds de prod envoient leur inventaire : k3s 1.33.1+k3s1, sans faille, à jour.
	for _, n := range []string{"srv1", "ag1"} {
		host := Target{ID: n + "/host", Node: n, Kind: KindHost, Name: n, Source: "host:" + n, Deploy: &report.Deploy{Cluster: "prod"}}
		must(t, st.SyncTargets(ctx, n, append(byNode[n], host), ""))
		must(t, st.ReplaceServices(ctx, host.ID, []report.Service{{Name: "k3s", Version: "1.33.1+k3s1", VersionFrom: "binary", State: "running", Exe: "/usr/local/bin/k3s"}}))
	}
	must(t, st.SyncTargets(ctx, "r2", byNode["r2"], ""))
	must(t, st.SyncTargets(ctx, "rk1", append(byNode["rk1"], Target{ID: "rk1/host", Node: "rk1", Kind: KindHost, Name: "rk1", Source: "host:rk1", Deploy: &report.Deploy{Cluster: "rke1"}}), ""))
	must(t, st.ReplaceEOL(ctx, map[string][]EOLCycle{"kubernetes": {{Cycle: "1.33", Latest: "1.33.1"}}}))

	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	byTitle := map[string]Action{}
	for _, a := range plan.Actions {
		byTitle[a.Title] = a
		t.Logf("%s | %s", a.Kind, a.Title)
	}
	k3s, ok := byTitle["Mettre à jour k3s 1.33.1+k3s1 sur le cluster prod (2 nœuds) : corrige aussi coredns, metrics-server et traefik (3 failles)"]
	if !ok || k3s.Kind != ActService || k3s.Command != "" || k3s.Fixes != 3 || len(k3s.Places) != 0 {
		t.Fatalf("geste de k3s : %+v", k3s)
	}
	steps := strings.Join(k3s.Steps, " | ")
	for _, w := range []string{
		"k3s sur les nœuds du cluster prod : ag1, srv1 ;",
		"Composants livrés par k3s : coredns, metrics-server et traefik (3 failles). k3s les redéploie à chaque démarrage",
		"k3s est déjà à la dernière version publiée de sa branche : les correctifs de ces composants viendront avec une prochaine version",
	} {
		if !strings.Contains(steps, w) {
			t.Errorf("étapes sans %q :\n%s", w, steps)
		}
	}
	// La fiche d'une machine qui porte des composants montre le geste de son cluster, même sans
	// être reconnue comme nœud (r2 n'envoie que ses pods).
	// Sa version est inconnue (aucun nœud ne la dit) : le geste reste, sans faille corrigée,
	// en entretien, et dit comment la donner (issue 42).
	const rke2Title = "Donner la version de RKE2 du cluster r2 : sans elle, Argonis ne peut pas évaluer rke2-ingress-nginx"
	rke2 := byTitle[rke2Title]
	if p, _ := st.Actions(ctx, "", "r2/host"); !slices.ContainsFunc(p.Actions, func(a Action) bool { return a.ID == rke2.ID }) {
		t.Errorf("fiche de r2 : le geste de RKE2 manque")
	}
	if a, ok := byTitle[rke2Title]; !ok || a.Project != "r2" || a.Fixes != 0 || a.Relevant != 0 || a.Urgent || a.VersionCheck != CheckUnknown ||
		!strings.Contains(strings.Join(a.Steps, " "), "liste des nœuds") {
		t.Errorf("geste de RKE2 : %+v", a)
	}
	for _, want := range []string{
		"Mettre à jour le chart Helm cert-manager (release kube-system/cert-manager)", "Mettre à jour l'image rancher/mirrored-pause",
		"Mettre à jour l'image rancher/mirrored-coredns-coredns", "Mettre à jour l'image rancher/mirrored-calico-node",
	} {
		found := false
		for title := range byTitle {
			found = found || strings.HasPrefix(title, want)
		}
		if !found {
			t.Errorf("geste attendu : %q", want)
		}
	}
	for title := range byTitle {
		if strings.Contains(title, "rke1") && strings.Contains(title, "k3s") {
			t.Errorf("k3s proposé sur le cluster RKE1 : %q", title)
		}
		if strings.Contains(title, "mirrored-metrics-server") || strings.Contains(title, "chart Helm traefik") || strings.Contains(title, "nginx-ingress-controller") {
			t.Errorf("geste d'image ou de chart pour un composant : %q", title)
		}
	}

	// Sans données de fin de support (hors ligne, ARGONIS_EOL_URL=off), Argonis ne sait pas si
	// k3s est à la dernière version de sa branche : il ne l'affirme pas.
	must(t, st.ClearEOL(ctx))
	plan, err = st.Actions(ctx, "", "")
	must(t, err)
	for _, a := range plan.Actions {
		if a.Kind != ActService || !strings.Contains(a.Title, "k3s") || !strings.Contains(a.Title, "prod") {
			continue
		}
		s := strings.Join(a.Steps, " | ")
		if strings.Contains(s, "déjà à la dernière version") || !strings.Contains(s, "Argonis ne connaît pas la dernière version publiée de la branche 1.33") {
			t.Errorf("k3s sans données : %s", s)
		}
	}
}
