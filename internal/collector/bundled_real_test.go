package collector

import (
	"context"
	"os"
	"testing"

	"github.com/LightInn/argonis/internal/kube"
	"github.com/LightInn/argonis/internal/report"
)

// Essai contre un vrai serveur k3s, ses composants d'origine déployés (voir
// docs/conception/essais-kubernetes.md, section 5) : chacun est reconnu comme livré par k3s.
//
//	ARGONIS_TEST_K3S_COMPONENTS=/chemin/racine go test ./internal/collector -run TestK3sComponentsReal -v
func TestK3sComponentsReal(t *testing.T) {
	root := os.Getenv("ARGONIS_TEST_K3S_COMPONENTS")
	if root == "" {
		t.Skip("ARGONIS_TEST_K3S_COMPONENTS non défini : essai réel sauté")
	}
	t.Run("serveur", func(t *testing.T) { checkComponents(t, root, false) })
	// Agent : l'identité du kubelet ne lit pas les charges de travail, ni donc l'Addon.
	t.Run("agent", func(t *testing.T) { checkComponents(t, root, true) })
}

func checkComponents(t *testing.T, root string, agent bool) {
	t.Helper()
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
	cs, err := c.Containers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, x := range cs {
		before := *DeployOf(x.Labels)
		after := bundled(DeployOf(x.Labels), x.Labels)
		hint, comp := report.BundledImage(after, x.Image)
		t.Logf("%s image=%s avant : %s %s/%s chart=%s %s ; après : %s %s ; image : %s %s", x.Name, x.Image,
			before.Manager, before.Namespace, before.Release, before.Chart, before.ChartVersion, after.Manager, after.Release, hint, comp)
		switch {
		case after.Manager == report.ManagerK3s:
			got[x.Name] = after.Release
		case agent && hint == report.ManagerK3s:
			// Sur un agent, l'image ; le principal la corrobore par le service k3s du nœud.
			got[x.Name] = comp
		}
	}
	want := map[string]string{
		"kube-system/coredns": "coredns", "kube-system/local-path-provisioner": "local-path-provisioner",
		"kube-system/metrics-server": "metrics-server", "kube-system/traefik": "traefik",
	}
	for name, comp := range want {
		if got[name] != comp {
			t.Errorf("%s : composant %q, attendu %q", name, got[name], comp)
		}
	}
	n := 0
	for name, comp := range got {
		if comp == "servicelb" {
			n++
			t.Logf("répartiteur : %s", name)
		}
	}
	if n != 1 {
		t.Errorf("répartiteur svclb : %d, attendu 1 (%v)", n, got)
	}
}
