package collector

import "testing"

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
