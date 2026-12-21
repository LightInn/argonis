package kube

import "testing"

// La charge de travail dit qui la déploie : ses labels, et les annotations de Helm (le nom de la
// release) et de k3s (le manifeste qui l'a appliquée), relevées sur un vrai k3s.
func TestDeployLabels(t *testing.T) {
	var m meta
	m.Labels = map[string]string{"objectset.rio.cattle.io/hash": "bce2", "k8s-app": "kube-dns", "app.kubernetes.io/managed-by": "Helm"}
	m.Annotations = map[string]string{
		"objectset.rio.cattle.io/owner-gvk": "k3s.cattle.io/v1, Kind=Addon", "objectset.rio.cattle.io/owner-name": "coredns",
		"objectset.rio.cattle.io/applied": "H4sIAAAA…", "meta.helm.sh/release-name": "traefik",
	}
	got := deployLabels(m)
	want := map[string]string{
		"objectset.rio.cattle.io/hash": "bce2", "app.kubernetes.io/managed-by": "Helm", "meta.helm.sh/release-name": "traefik",
		"objectset.rio.cattle.io/owner-gvk": "k3s.cattle.io/v1, Kind=Addon", "objectset.rio.cattle.io/owner-name": "coredns",
	}
	if len(got) != len(want) {
		t.Fatalf("labels : %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s : %q, attendu %q", k, got[k], v)
		}
	}
}
