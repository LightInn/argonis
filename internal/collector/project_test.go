package collector

import (
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

func TestProjectOf(t *testing.T) {
	for _, c := range []struct {
		labels   map[string]string
		project  string
		platform bool
	}{
		{map[string]string{"com.docker.compose.project": "blog"}, "blog", false},
		{map[string]string{NamespaceLabel: "shop", "app.kubernetes.io/instance": "shop-api"}, "shop-api", false},
		{map[string]string{NamespaceLabel: "shop", "app.kubernetes.io/part-of": "shop", "app.kubernetes.io/instance": "shop-api"}, "shop", false},
		{map[string]string{NamespaceLabel: "wiki"}, "wiki", false},
		{map[string]string{NamespaceLabel: "default"}, "", false},
		{map[string]string{NamespaceLabel: "kube-system", "app.kubernetes.io/instance": "traefik"}, "Plateforme Kubernetes", true},
		{nil, "", false},
	} {
		p, pl := ProjectOf(c.labels)
		if p != c.project || pl != c.platform {
			t.Errorf("%v : %q %v, attendu %q %v", c.labels, p, pl, c.project, c.platform)
		}
	}
}

func TestDeployOfFluxLabelsFromWorkload(t *testing.T) {
	d := DeployOf(map[string]string{
		NamespaceLabel: "infisical", "argonis.io/workload": "Deployment/infisical-infisical-standalone-infisical",
		"helm.toolkit.fluxcd.io/name": "infisical", "helm.toolkit.fluxcd.io/namespace": "infisical", "helm.sh/chart": "infisical-standalone-1.12.13",
	})
	if d.Manager != report.ManagerFluxHelm || d.Release != "infisical" || d.Chart != "infisical-standalone" || d.ChartVersion != "1.12.13" || d.Namespace != "infisical" {
		t.Fatalf("%+v", d)
	}
}
