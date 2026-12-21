package collector

import (
	"context"
	"os"
	"slices"
	"testing"

	"github.com/LightInn/argonis/internal/kube"
)

// Essai contre un vrai serveur k3s dont le cluster a trois nœuds (voir
// docs/conception/essais-kubernetes.md, section 6) : le nœud serveur les liste tous, un agent
// (identité du kubelet) ne dit que le sien.
//
//	ARGONIS_TEST_K3S_NODES=/chemin/racine go test ./internal/collector -run TestKubeClusterReal -v
func TestKubeClusterReal(t *testing.T) {
	root := os.Getenv("ARGONIS_TEST_K3S_NODES")
	if root == "" {
		t.Skip("ARGONIS_TEST_K3S_NODES non défini : essai réel sauté")
	}
	for _, agent := range []bool{false, true} {
		dst := t.TempDir()
		if err := os.CopyFS(dst, os.DirFS(root)); err != nil {
			t.Fatal(err)
		}
		if agent {
			if err := os.Remove(dst + "/etc/rancher/k3s/k3s.yaml"); err != nil {
				t.Fatal(err)
			}
		}
		d, ok := kube.DetectLocal(dst)
		if !ok {
			t.Fatal("k3s non détecté")
		}
		c, err := kube.OpenLocal(dst, d)
		if err != nil {
			t.Fatal(err)
		}
		k := kubeCluster(context.Background(), &Runtimes{Parts: []Runtime{c}})
		t.Logf("agent=%v : %+v", agent, k)
		want := []string{"ag1", "essai-srv", "worker-3"}
		if agent {
			want = nil
		}
		if k == nil || k.Node != "essai-srv" || !slices.Equal(k.Nodes, want) {
			t.Errorf("agent=%v : %+v, nœuds attendus %v", agent, k, want)
		}
	}
}
