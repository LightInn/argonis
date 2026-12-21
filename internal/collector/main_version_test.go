package collector

import (
	"context"
	"slices"
	"testing"

	"github.com/LightInn/argonis/internal/docker"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/report"
)

// Issue 39, QA : une image est analysée une fois, avec son premier conteneur. La version du
// module Go principal ne doit pas dépendre de cet ordre : un conteneur épinglé par condensat
// seul n'efface pas le tag d'un autre conteneur de la même image ; deux tags qui se
// contredisent ne donnent aucune version, quel que soit l'ordre.
func TestMainVersionAnyContainerOfTheImage(t *testing.T) {
	const id = "sha256:0a1b2c"
	for _, c := range []struct {
		name string
		refs []string
		want string
	}{
		{"condensat seul et tag", []string{"grafana/grafana@sha256:0a1b2c", "grafana/grafana:12.3.1"}, "12.3.1"},
		{"deux tags de la même version", []string{"grafana/grafana:12.3.1-ubuntu", "docker.io/grafana/grafana:12.3.1"}, "12.3.1"},
		{"tags contradictoires", []string{"grafana/grafana:12.2.0", "grafana/grafana:12.3.1"}, "(devel)"},
		{"tag d'une autre image : ignoré", []string{"grafana/grafana@sha256:0a1b2c", "mycorp/outils:2.0.0"}, "(devel)"},
	} {
		for _, order := range [][]string{c.refs, {c.refs[1], c.refs[0]}} {
			if got := scannedMainVersion(t, id, order); got != c.want {
				t.Errorf("%s, ordre %q : %q, attendu %q", c.name, order, got, c.want)
			}
		}
	}
}

// scannedMainVersion : la version du module principal de l'image id, lancée sous ces références.
func scannedMainVersion(t *testing.T, id string, refs []string) string {
	t.Helper()
	iv := Inventorier{TmpDir: t.TempDir(), Runtime: stuckRuntime{}}
	iv.ScanImage = func(context.Context, string) ([]inventory.Package, error) {
		return []inventory.Package{{Ecosystem: "Go", Name: "github.com/grafana/grafana", Version: "(devel)", Main: true}}, nil
	}
	r := report.Report{Images: map[string]report.Inventory{}}
	var cs []docker.Container
	for i, ref := range refs {
		cs = append(cs, docker.Container{Name: "grafana-" + string(rune('a'+i)), Image: ref, ImageID: id, State: "running"})
	}
	byImage, ids := iv.containers(&r, cs)
	if err := iv.images(context.Background(), &r, byImage, ids); err != nil {
		t.Fatal(err)
	}
	pkgs := r.Images[id].Packages
	if i := slices.IndexFunc(pkgs, func(p report.Package) bool { return p.Ecosystem == "Go" }); i >= 0 {
		return pkgs[i].Version
	}
	t.Fatalf("module absent : %+v", r.Images[id])
	return ""
}

// Issue 39 : un seul conteneur, lancé par condensat ; les tags locaux de son image (RepoTags,
// lus par Docker avec l'image) donnent la version.
func TestMainVersionRepoTags(t *testing.T) {
	const id = "sha256:0a1b2c"
	iv := Inventorier{TmpDir: t.TempDir(), Runtime: stuckRuntime{}}
	iv.ScanImage = func(context.Context, string) ([]inventory.Package, error) {
		return []inventory.Package{{Ecosystem: "Go", Name: "github.com/grafana/grafana", Version: "(devel)", Main: true}}, nil
	}
	r := report.Report{Images: map[string]report.Inventory{}}
	byImage, ids := iv.containers(&r, []docker.Container{{
		Name: "grafana", Image: "grafana/grafana@sha256:0a1b2c", ImageID: id, State: "running",
		RepoTags: []string{"grafana/grafana:12.3.1", "grafana/grafana:latest"},
	}})
	if err := iv.images(context.Background(), &r, byImage, ids); err != nil {
		t.Fatal(err)
	}
	if v := r.Images[id].Packages[0].Version; v != "12.3.1" {
		t.Errorf("version : %q", v)
	}
	if tags := r.Containers[0].RepoTags; len(tags) != 2 {
		t.Errorf("tags transmis : %q", tags)
	}
}
