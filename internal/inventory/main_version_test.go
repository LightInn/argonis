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
		ResolveMainVersion(pkgs, []string{c.image}, c.source, c.label)
		if pkgs[0].Version != c.want {
			t.Errorf("%s : %q, attendu %q", c.name, pkgs[0].Version, c.want)
		}
	}
}

// Plusieurs références de la même image : l'étiquette passe avant les tags, un condensat seul
// n'efface pas un tag, deux tags contradictoires ne donnent rien, quel que soit l'ordre.
func TestResolveMainVersionRefs(t *testing.T) {
	for _, c := range []struct {
		name, label string
		refs        []string
		want        string
	}{
		{"condensat seul et tag", "", []string{"grafana/grafana@sha256:0123", "grafana/grafana:12.3.1"}, "12.3.1"},
		{"tags contradictoires", "", []string{"grafana/grafana:12.2.0", "grafana/grafana:12.3.1"}, "(devel)"},
		{"étiquette avant des tags contradictoires", "12.3.1", []string{"grafana/grafana:12.2.0", "grafana/grafana:latest"}, "12.3.1"},
		{"tag d'une autre image ignoré", "", []string{"grafana/grafana:latest", "mycorp/dashboards:2.0.0"}, "(devel)"},
	} {
		for _, refs := range [][]string{c.refs, {c.refs[1], c.refs[0]}} {
			pkgs := []Package{{Ecosystem: "Go", Name: "github.com/grafana/grafana", Version: "(devel)", Main: true}}
			ResolveMainVersion(pkgs, refs, "", c.label)
			if pkgs[0].Version != c.want {
				t.Errorf("%s, %q : %q, attendu %q", c.name, refs, pkgs[0].Version, c.want)
			}
		}
	}
}
