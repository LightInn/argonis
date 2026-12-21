package store

import (
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// La marche à suivre d'un cluster qui refuse ou ne répond pas dépend de l'identité d'Argonis :
// le chart (compte de service), ou le kubeconfig d'un nœud, où il n'y a pas de chart.
func TestKubeSourceHow(t *testing.T) {
	denied := "kubernetes : liste des pods : kubernetes /api/v1/pods : HTTP 403"
	down := "Get \"https://127.0.0.1:6443/api/v1/pods\": dial tcp 127.0.0.1:6443: connect: connection refused"
	cases := []struct {
		name       string
		src        report.Source
		want, nope []string
	}{
		{
			"chart, refus",
			report.Source{Kind: report.SourceKube, Name: "prod", Error: denied},
			[]string{"helm list -n argonis", "--reuse-values --version <version installée>", "kubectl auth can-i list pods -A --as=system:serviceaccount:argonis:argonis"},
			[]string{"sudo"},
		},
		{
			"chart, injoignable",
			report.Source{Kind: report.SourceKube, Name: "prod", Error: down},
			[]string{"kubectl get --raw /readyz", "kubectl -n argonis logs"},
			[]string{"sudo", "helm"},
		},
		{
			"nœud k3s, refus",
			report.Source{Kind: report.SourceKube, Name: "prod", Node: "srv-a", Kubeconfig: "/etc/rancher/k3s/k3s.yaml", Error: denied},
			[]string{"sudo k3s kubectl --kubeconfig /etc/rancher/k3s/k3s.yaml auth can-i list pods -A"},
			[]string{"helm", "serviceaccount"},
		},
		{
			"nœud agent k3s, refus",
			report.Source{Kind: report.SourceKube, Name: "prod", Node: "srv-a", Kubeconfig: "/var/lib/rancher/k3s/agent/kubelet.kubeconfig", Error: denied},
			[]string{"sudo k3s kubectl --kubeconfig /var/lib/rancher/k3s/agent/kubelet.kubeconfig get pods -A --field-selector spec.nodeName=srv-a -o name"},
			[]string{"helm", "auth can-i"},
		},
		{
			"nœud RKE2, injoignable",
			report.Source{Kind: report.SourceKube, Name: "prod", Node: "srv-a", Kubeconfig: "/etc/rancher/rke2/rke2.yaml", Error: down},
			[]string{"sudo /var/lib/rancher/rke2/bin/kubectl --kubeconfig /etc/rancher/rke2/rke2.yaml get --raw /readyz"},
			[]string{"helm"},
		},
	}
	for _, c := range cases {
		s := &ScanSource{Source: c.src, Reporter: "srv-a", Failures: 1}
		steps, cmd := kubeSourceHow(s)
		all := cmd + "\n" + strings.Join(steps, "\n")
		for _, w := range c.want {
			if !strings.Contains(cmd, w) {
				t.Errorf("%s : %q absent de la commande %q", c.name, w, cmd)
			}
		}
		for _, n := range c.nope {
			if strings.Contains(all, n) {
				t.Errorf("%s : %q ne s'applique pas ici : %q", c.name, n, all)
			}
		}
		if strings.HasPrefix(c.name, "nœud") && !strings.Contains(all, c.src.Kubeconfig+" sur srv-a") {
			t.Errorf("%s : le kubeconfig lu n'est pas nommé : %q", c.name, all)
		}
	}
}
