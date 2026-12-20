package kube

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/docker"
)

// Essai contre un vrai k3s, lancé à la main : un plan de contrôle k3s dans un conteneur non
// privilégié, des charges de travail réelles, et les vrais fichiers du nœud copiés dans un hôte
// factice (voir docs/conception/essais-kubernetes.md) :
//
//	ARGONIS_TEST_K3S_ROOT=/chemin/racine go test ./internal/kube -run TestLocalK3sReal -v
//
// La racine contient etc/rancher/k3s/k3s.yaml et var/lib/rancher/k3s/agent/ tels que k3s les
// écrit (seul le port de l'API est changé, pour viser le port publié du conteneur).
func TestLocalK3sReal(t *testing.T) {
	root := copiedRoot(t, "ARGONIS_TEST_K3S_ROOT")
	t.Run("serveur", func(t *testing.T) { checkRealNode(t, root, false) })

	// Agent : pas de k3s.yaml, seulement le kubeconfig du kubelet.
	agent := copiedRoot(t, "ARGONIS_TEST_K3S_ROOT")
	if err := os.Remove(filepath.Join(agent, "etc/rancher/k3s/k3s.yaml")); err != nil {
		t.Fatal(err)
	}
	t.Run("agent", func(t *testing.T) { checkRealNode(t, agent, true) })
}

// copiedRoot copie la racine désignée par la variable env dans un dossier du test (sautée sans
// elle) : l'essai lit cette copie, jamais la racine elle-même.
func copiedRoot(t *testing.T, env string) string {
	t.Helper()
	src := os.Getenv(env)
	if src == "" {
		t.Skip(env + " non défini : essai réel sauté")
	}
	dst := t.TempDir()
	if err := os.CopyFS(dst, os.DirFS(src)); err != nil {
		t.Fatal(err)
	}
	return dst
}

func checkRealNode(t *testing.T, root string, agent bool) {
	t.Helper()
	ctx := context.Background()
	d, ok := DetectLocal(root)
	if !ok || d.Name != "k3s" {
		t.Fatalf("k3s non détecté : %+v %v", d, ok)
	}
	c, err := OpenLocal(root, d)
	if err != nil {
		t.Fatal(err)
	}
	if c.NodeName != "essai-srv" || c.KubeletIdentity != agent {
		t.Fatalf("nœud %q, identité du kubelet %v", c.NodeName, c.KubeletIdentity)
	}
	cs, err := c.Containers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]docker.Container{}
	var names []string
	for _, x := range cs {
		t.Logf("%s image=%s état=%s ids=%d ports=%v projet=%q charge=%q cluster=%q",
			x.Name, x.Image, x.State, len(x.RuntimeIDs), x.PublicPorts, x.Labels["argonis.io/project"], x.Labels["argonis.io/workload"], x.Labels[ClusterLabel])
		by[x.Name] = x
		names = append(names, x.Name)
	}
	for _, w := range c.Warnings() {
		t.Logf("avertissement : %s", w)
	}
	slices.Sort(names)
	// Une cible par charge de travail du nœud ; le pod de l'autre nœud et le Job terminé n'y sont pas.
	if want := []string{"boutique/db", "boutique/web", "kube-system/journaux"}; !slices.Equal(names, want) {
		t.Fatalf("cibles %v, attendu %v", names, want)
	}
	if n := len(by["boutique/web"].RuntimeIDs); n != 3 {
		t.Errorf("les 3 réplicas de web forment une cible : %d conteneurs", n)
	}
	if n := len(by["boutique/db"].RuntimeIDs); n != 2 {
		t.Errorf("les 2 pods du StatefulSet db forment une cible : %d conteneurs", n)
	}
	if !strings.HasPrefix(by["boutique/web"].Labels[ClusterLabel], "k8s-") {
		t.Errorf("cluster : %q", by["boutique/web"].Labels[ClusterLabel])
	}
	exposed := len(by["boutique/web"].PublicPorts) > 0
	if exposed == agent { // l'agent ne lit pas les Ingress
		t.Errorf("exposition par l'Ingress (agent : %v) : %v", agent, by["boutique/web"].PublicPorts)
	}
}

// Essai contre un vrai contrôleur k0s (conteneur non privilégié, sans worker) : son
// admin.conf réel est reconnu, et le cluster répond avec l'identité de l'administrateur.
//
//	ARGONIS_TEST_K0S_ROOT=/chemin/racine go test ./internal/kube -run TestLocalK0sReal -v
func TestLocalK0sReal(t *testing.T) {
	root := copiedRoot(t, "ARGONIS_TEST_K0S_ROOT")
	d, ok := DetectLocal(root)
	if !ok || d.Name != "k0s" {
		t.Fatalf("k0s non détecté : %+v %v", d, ok)
	}
	c, err := OpenLocal(root, d)
	if err != nil {
		t.Fatal(err)
	}
	if c.KubeletIdentity || !strings.HasPrefix(c.ClusterName(), "k8s-") {
		t.Fatalf("identité du kubelet %v, cluster %q", c.KubeletIdentity, c.ClusterName())
	}
	cs, err := c.Containers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("nœud %q, %d cibles, cluster %s", c.NodeName, len(cs), c.ClusterName())
}
