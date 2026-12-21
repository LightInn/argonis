package collector

import (
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

func TestDeployOf(t *testing.T) {
	cases := []struct {
		name   string
		labels map[string]string
		want   report.Deploy
	}{
		{
			"chart Helm installé à la main",
			map[string]string{
				NamespaceLabel: "db", "helm.sh/chart": "postgresql-12.1.2", "app.kubernetes.io/managed-by": "Helm",
				"app.kubernetes.io/instance": "pg", "argonis.io/workload": "StatefulSet/pg",
			},
			report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerHelm, Namespace: "db", Workload: "StatefulSet/pg", Chart: "postgresql", ChartVersion: "12.1.2", Release: "pg"},
		},
		{
			"HelmRelease de Flux",
			map[string]string{NamespaceLabel: "shop", "helm.toolkit.fluxcd.io/name": "shop", "helm.sh/chart": "kube-prometheus-stack-45.0.0-rc.1"},
			report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerFluxHelm, Namespace: "shop", Chart: "kube-prometheus-stack", ChartVersion: "45.0.0-rc.1", Release: "shop"},
		},
		{
			"Argo CD",
			map[string]string{NamespaceLabel: "web", "argocd.argoproj.io/instance": "site"},
			report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerArgoCD, Namespace: "web", Release: "site"},
		},
		{
			"kubectl",
			map[string]string{NamespaceLabel: "default", "argonis.io/workload": "Deployment/api", "argonis.io/container": "api"},
			report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerKubectl, Namespace: "default", Workload: "Deployment/api", Container: "api"},
		},
		{
			"docker compose",
			map[string]string{"com.docker.compose.project": "blog", "com.docker.compose.project.working_dir": "/srv/blog", "com.docker.compose.service": "web", "com.docker.compose.version": "1.29.2"},
			report.Deploy{Runtime: report.RuntimeDocker, Manager: report.ManagerCompose, ComposeProject: "blog", ComposeDir: "/srv/blog", Service: "web", ComposeVersion: "1.29.2"},
		},
		{
			"Coolify",
			map[string]string{"coolify.applicationId": "3", "com.docker.compose.project": "x"},
			report.Deploy{Runtime: report.RuntimeDocker, Manager: report.ManagerCoolify, ComposeProject: "x"},
		},
		{"docker run", map[string]string{}, report.Deploy{Runtime: report.RuntimeDocker, Manager: report.ManagerDocker}},
	}
	for _, c := range cases {
		if got := DeployOf(c.labels); *got != c.want {
			t.Errorf("%s :\n  %+v\nattendu\n  %+v", c.name, *got, c.want)
		}
	}
}

func TestPrivateImage(t *testing.T) {
	for img, want := range map[string]bool{
		"harbor.exemple.org/shop/web:1.4":            true,
		"registry.local:5000/app":                    true,
		"localhost:5000/app":                         true,
		"harbor.exemple.org/dockerhub/library/nginx": false, // cache de Docker Hub
		"harbor.exemple.org/ghcr-proxy/x/y":          false,
		"nginx:1.25":                                 false,
		"bitnami/redis":                              false,
		"ghcr.io/moi/app":                            false, // public : ARGONIS_OWN_IMAGES pour les vôtres
		"quay.io/prometheus/prometheus":              false,
		"europe-docker.pkg.dev/projet/app/web":       true,
	} {
		if got := PrivateImage(img); got != want {
			t.Errorf("PrivateImage(%q) = %v, attendu %v", img, got, want)
		}
	}
}

func TestFileLink(t *testing.T) {
	for _, c := range []struct{ url, branch, want string }{
		{"https://github.com/moi/gitops.git", "main", "https://github.com/moi/gitops/blob/main/apps/a.yaml#L7"},
		{"git@gitlab.com:moi/infra.git", "", "https://gitlab.com/moi/infra/-/blob/HEAD/apps/a.yaml#L7"},
		{"https://jeton@git.exemple.org/moi/infra", "prod", "https://git.exemple.org/moi/infra/blob/prod/apps/a.yaml#L7"},
		{"", "", ""},
	} {
		if got := FileLink(c.url, c.branch, "apps/a.yaml", 7); got != c.want {
			t.Errorf("FileLink(%q) = %q, attendu %q", c.url, got, c.want)
		}
	}
}
