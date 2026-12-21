package ingest

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
)

// Le cluster qu'un secondaire dit lire : un nom de nœud qui n'en est pas un est écarté, une liste
// trop longue aussi ; sans liste des conteneurs, ce qu'on savait reste.
func TestKubeCoverage(t *testing.T) {
	got := cleanKube(&report.KubeCluster{Cluster: "prod", Node: "srv1", Nodes: []string{"srv1", "worker-3", "Pas un nom", "x;rm -rf /", ""}})
	if got == nil || !slices.Equal(got.Nodes, []string{"srv1", "worker-3"}) {
		t.Errorf("cleanKube = %+v", got)
	}
	// La version d'un nœud finit dans une commande : seule une version de kubelet passe.
	got = cleanKube(&report.KubeCluster{
		Cluster: "prod", Node: "srv1", Nodes: []string{"srv1", "ag1", "ag2"},
		Versions: map[string]string{"srv1": "v1.33.1+k3s1", "ag1": "v1.33.1; reboot", "ag2": "1.31.4-eks-abc", "autre": "v1.0.0"},
	})
	if got == nil || len(got.Versions) != 2 || got.Versions["srv1"] != "v1.33.1+k3s1" || got.Versions["ag2"] != "1.31.4-eks-abc" {
		t.Errorf("versions : %+v", got)
	}
	if cleanKube(&report.KubeCluster{Cluster: "prod", Node: "../x"}) != nil || cleanKube(&report.KubeCluster{}) != nil {
		t.Error("nœud ou cluster invalide accepté")
	}
	long := make([]string, report.MaxKubeNodes+1)
	for i := range long {
		long[i] = "n"
	}
	if k := cleanKube(&report.KubeCluster{Cluster: "prod", Node: "n", Nodes: long}); k == nil || len(k.Nodes) != 0 {
		t.Errorf("liste trop longue gardée : %d", len(k.Nodes))
	}

	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	r := report.Report{
		HostName: "srv1", DockerOK: true, Images: map[string]report.Inventory{},
		Kube: &report.KubeCluster{Cluster: "prod", Node: "srv1", Nodes: []string{"srv1", "worker-3"}},
	}
	if err := Apply(ctx, st, "srv1", store.RolePrimary, r); err != nil {
		t.Fatal(err)
	}
	r.DockerOK, r.Kube = false, nil // liste des pods indisponible : rien n'est oublié
	if err := Apply(ctx, st, "srv1", store.RolePrimary, r); err != nil {
		t.Fatal(err)
	}
	us, err := st.UncoveredNodes(ctx, store.WholeFleet)
	if err != nil {
		t.Fatal(err)
	}
	if len(us) != 1 || strings.Join(us[0].Missing, ",") != "worker-3" {
		t.Errorf("non couverts = %+v", us)
	}
}
