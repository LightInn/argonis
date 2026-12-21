package ingest

import (
	"context"
	"slices"
	"testing"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Issue 39 : une image analysée une fois, quand seul un conteneur épinglé par condensat la
// lançait, garde son Grafana « (devel) ». Elle n'est pas réanalysée au tour suivant ; quand un
// conteneur de la même image apparaît sous un tag de version, ou sous un nom qui rend son
// étiquette OCI de version lisible, le module reprend sa version à l'ingestion, sans nouvel
// inventaire de l'image. Deux tags contradictoires n'en donnent aucune. Dans les deux ordres.
func TestMainVersionLaterContainer(t *testing.T) {
	const id = "sha256:0a1b2c"
	for _, c := range []struct {
		name, label, first string
		later              []string
		want               string
	}{
		{"tag de version apparu", "", "grafana/grafana@sha256:0a1b2c", []string{"grafana/grafana:12.3.1"}, "12.3.1"},
		{"étiquette rendue lisible par le nom", "12.3.1", "sha256:0a1b2c", []string{"grafana/grafana:latest"}, "12.3.1"},
		{"tags contradictoires", "", "grafana/grafana@sha256:0a1b2c", []string{"grafana/grafana:12.2.0", "grafana/grafana:12.3.1"}, "(devel)"},
		{"tag d'une autre image", "", "grafana/grafana@sha256:0a1b2c", []string{"mycorp/outils:2.0.0"}, "(devel)"},
	} {
		refs := append([]string{c.first}, c.later...)
		for _, order := range [][]string{refs, reversed(refs)} {
			if got := laterVersion(t, id, c.first, c.label, order); got != c.want {
				t.Errorf("%s, %q : %q, attendu %q", c.name, order, got, c.want)
			}
		}
	}
}

// laterVersion : la version du module principal après un premier inventaire (image lancée sous
// first seulement), puis un tour où l'image, déjà inventoriée, tourne sous refs.
func laterVersion(t *testing.T, id, first, label string, refs []string) string {
	t.Helper()
	ctx := context.Background()
	st := storetest.Open(t)
	r := report.Report{
		DockerOK: true, NoHost: true, Containers: []report.Container{{Name: "grafana", Image: first, ImageID: id, State: "running"}},
		Images: map[string]report.Inventory{id: {Version: label, Packages: []report.Package{
			{Ecosystem: "Go", Name: "github.com/grafana/grafana", Version: "(devel)", Location: "usr/share/grafana/bin/grafana"},
			{Ecosystem: "Go", Name: "stdlib", Version: "1.24.4", Location: "usr/share/grafana/bin/grafana"},
		}}},
	}
	if err := Apply(ctx, st, "vps1", store.RolePrimary, r); err != nil {
		t.Fatal(err)
	}
	r = report.Report{DockerOK: true, NoHost: true, Images: map[string]report.Inventory{}}
	for i, ref := range refs {
		r.Containers = append(r.Containers, report.Container{Name: "grafana-" + string(rune('a'+i)), Image: ref, ImageID: id, State: "running"})
	}
	if err := Apply(ctx, st, "vps1", store.RolePrimary, r); err != nil {
		t.Fatal(err)
	}
	keys, err := st.UniquePackages(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(keys, func(k store.PkgKey) bool { return k.Name == "github.com/grafana/grafana" }); i >= 0 {
		return keys[i].Version
	}
	t.Fatalf("module absent : %+v", keys)
	return ""
}

func reversed(s []string) []string {
	r := slices.Clone(s)
	slices.Reverse(r)
	return r
}

// Les tags locaux envoyés par un secondaire servent aussi, bornés et validés.
func TestMainVersionRepoTagsFromSecondary(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	tags := []string{"grafana/grafana:12.3.1", "pas une référence !"}
	for range maxRepoTags {
		tags = append(tags, "grafana/grafana:latest")
	}
	r := report.Report{
		DockerOK: true, NoHost: true, Containers: []report.Container{{Name: "grafana", Image: "grafana/grafana@sha256:0a1b2c", ImageID: "sha256:0a1b2c", State: "running", RepoTags: tags}},
		Images: map[string]report.Inventory{"sha256:0a1b2c": {Packages: []report.Package{{Ecosystem: "Go", Name: "github.com/grafana/grafana", Version: "(devel)"}}}},
	}
	if _, err := Receive(ctx, st, "vps2", r); err != nil {
		t.Fatal(err)
	}
	keys, err := st.UniquePackages(ctx)
	if err != nil || len(keys) != 1 || keys[0].Version != "12.3.1" {
		t.Errorf("version : %+v %v", keys, err)
	}
	if got := validTags(tags); len(got) != maxRepoTags-1 {
		t.Errorf("tags gardés : %d", len(got))
	}
}
