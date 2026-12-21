package inventory

import "testing"

// Issue 39 : le module principal d'un binaire Go sans version (« (devel) ») prend la vraie
// version de l'image qui le livre : son étiquette OCI org.opencontainers.image.version, sinon
// son tag, quand l'image est bien celle de ce module.
func TestResolveMainVersion(t *testing.T) {
	const grafana = "github.com/grafana/grafana"
	cases := []struct {
		name, image, source, label, mod, version string
		main                                     bool
		want                                     string
	}{
		{"tag de l'image", "grafana/grafana:14.5.1", "", "", grafana, "(devel)", true, "14.5.1"},
		{"étiquette OCI d'abord", "docker.io/grafana/grafana:latest", "https://github.com/grafana/grafana", "14.5.1", grafana, "(devel)", true, "14.5.1"},
		{"variante de l'image", "grafana/grafana:14.5.1-ubuntu", "", "", grafana, "(devel)", true, "14.5.1"},
		{"préversion gardée", "grafana/grafana:v14.5.0-rc1", "", "", grafana, "(devel)", true, "14.5.0-rc1"},
		{"dépôt source de l'image", "registre.example/monitoring/dashboards:14.5.1", "https://github.com/grafana/grafana.git", "", grafana, "(devel)", true, "14.5.1"},
		{"autre module : inchangé", "grafana/grafana:14.5.1", "", "", "github.com/acme/outil", "(devel)", true, "(devel)"},
		{"image sans tag de version", "grafana/grafana:latest", "", "", grafana, "(devel)", true, "(devel)"},
		{"image par condensat", "grafana/grafana@sha256:0123", "", "", grafana, "(devel)", true, "(devel)"},
		{"tag épinglé par condensat (Renovate)", "grafana/grafana:8.3.0@sha256:0123", "", "", grafana, "(devel)", true, "8.3.0"},
		{"registre avec port", "registre.local:5000/grafana/grafana:8.3.0", "", "", grafana, "(devel)", true, "8.3.0"},
		{"version connue : inchangée", "grafana/grafana:14.5.1", "", "", grafana, "14.4.0", true, "14.4.0"},
		{"dépendance : inchangée", "grafana/grafana:14.5.1", "", "", grafana, "(devel)", false, "(devel)"},
	}
	for _, c := range cases {
		pkgs := []Package{{Ecosystem: "Go", Name: c.mod, Version: c.version, Main: c.main}}
		ResolveMainVersion(pkgs, c.image, c.source, c.label)
		if pkgs[0].Version != c.want {
			t.Errorf("%s : %q, attendu %q", c.name, pkgs[0].Version, c.want)
		}
	}
}
