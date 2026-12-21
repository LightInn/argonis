package store

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

func TestMachines(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:web", []Pkg{{Ecosystem: "npm", Name: "vite", Version: "5"}}, ""))
	must(t, st.SyncTargets(ctx, "vps1", []Target{
		{ID: "vps1/container:web", Kind: KindContainer, Name: "web", Source: "image:web", Own: true, CoolifyFQDN: "https://web.exemple.org"},
	}, ""))
	must(t, st.SyncTargets(ctx, "vps1.ct", []Target{
		{ID: "vps1.ct/host", Kind: KindHost, Name: "vps1.ct", Deploy: &report.Deploy{Runtime: report.RuntimeProxmox, Manager: report.ManagerProxmox, Instance: "101"}},
	}, ""))
	must(t, st.SyncTargets(ctx, "k3s1", []Target{
		{ID: "k3s1/pod:a", Kind: KindContainer, Name: "a", Deploy: &report.Deploy{Runtime: report.RuntimeKube, Cluster: "prod-eu", Namespace: "boutique"}},
	}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "GHSA-kev", Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-2026-0002"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"npm", "vite", "5"}, []PkgVuln{{VulnID: "GHSA-kev", Fixed: "5.1"}}))
	now := time.Now()
	must(t, st.TouchNode(ctx, "vps1", RolePrimary, "v1", time.Minute, ""))
	must(t, st.TouchNode(ctx, "vps1.ct", RolePrimary, "v1", time.Minute, ""))
	for name, seen := range map[string]time.Time{"k3s1": now, "muette": now.Add(-2 * time.Hour)} {
		_, err := st.db.ExecContext(ctx, `INSERT INTO nodes(name, role, public_key, registered_at, last_seen, interval_s) VALUES (?, ?, '', ?, ?, 60)`,
			name, RoleSecondary, seen.UTC().Format(time.RFC3339), seen.UTC().Format(time.RFC3339))
		must(t, err)
	}

	// Le nœud k3s1 lit ses pods ; le pod du chart de « preprod », secondaire, lit tout son cluster.
	must(t, st.ReplaceKubeCoverage(ctx, "k3s1", &report.KubeCluster{Cluster: "prod-eu", Node: "k3s1"}))
	must(t, st.SyncTargets(ctx, "preprod", []Target{
		{ID: "preprod/pod:b", Kind: KindContainer, Name: "b", Deploy: &report.Deploy{Runtime: report.RuntimeKube, Cluster: "preprod", Namespace: "boutique"}},
	}, ""))
	_, err := st.db.ExecContext(ctx, `INSERT INTO nodes(name, role, public_key, registered_at, last_seen, interval_s) VALUES ('preprod', ?, '', ?, ?, 60)`,
		RoleSecondary, now.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	must(t, err)
	must(t, st.ReplaceKubeCoverage(ctx, "preprod", &report.KubeCluster{Cluster: "preprod"}))

	ms, err := st.Machines(ctx, now)
	must(t, err)
	names := make([]string, len(ms))
	for i, m := range ms {
		names[i] = m.Name
	}
	// Silencieuse d'abord (on ne sait plus rien), puis les gestes, puis le reste.
	if !slices.Equal(names, []string{"muette", "vps1", "k3s1", "preprod", "vps1.ct"}) {
		t.Fatalf("ordre : %v", names)
	}
	by := map[string]Machine{}
	for _, m := range ms {
		by[m.Name] = m
	}
	if m := by["vps1"]; m.Role != MachinePrimary || m.Gestes != 1 || m.Targets != 1 {
		t.Errorf("principal : %+v", m)
	}
	if m := by["vps1.ct"]; m.Role != MachineProxmox || m.HostID != "vps1.ct/host" {
		t.Errorf("conteneur LXC : %+v", m)
	}
	if m := by["k3s1"]; m.Role != MachineSecondary || !m.Kube || m.WholeCluster || !slices.Equal(m.Clusters, []string{"prod-eu"}) || m.HostID != "" {
		t.Errorf("nœud de cluster : %+v", m)
	}
	if m := by["preprod"]; m.Role != MachineSecondary || !m.WholeCluster || !slices.Equal(m.Clusters, []string{"preprod"}) {
		t.Errorf("secondaire du chart : %+v", m)
	}
	if m := by["muette"]; !m.Silent || !m.Needs() {
		t.Errorf("silencieuse : %+v", m)
	}

	// Restreinte à un dossier : seules ses machines.
	must(t, st.SetFleetRules(ctx, "k8s=cluster:prod-*", ""))
	ms, err = st.Machines(WithFolder(ctx, "k8s"), now)
	must(t, err)
	if len(ms) != 1 || ms[0].Name != "k3s1" || !slices.Equal(ms[0].Folders, []string{"k8s"}) {
		t.Fatalf("dossier k8s : %+v", ms)
	}
}
