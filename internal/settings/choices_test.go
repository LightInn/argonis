package settings

import (
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/store"
)

var catalog = store.RepoCatalog{Repos: []store.CatalogRepo{
	{FullName: "o/infra", Branch: "main", Private: true},
	{FullName: "o/gitops", Branch: "prod"},
	{FullName: "autre/infra", Branch: "main"},
	{FullName: "g/site", Branch: "main"},
}}

func TestRepoChoicesMarksConfiguredRepos(t *testing.T) {
	lines := "infra=https://github.com/O/infra.git@main\nlocal=/srv/gitops\ngithub:g/*"
	got := map[string]RepoChoice{}
	for _, c := range RepoChoices(lines, catalog) {
		got[c.FullName] = c
	}
	if !got["o/infra"].Checked || got["o/gitops"].Checked || got["autre/infra"].Checked {
		t.Errorf("cases : %+v", got)
	}
	if got["g/site"].Group != "github:g/*" {
		t.Errorf("un dépôt couvert par un groupe doit le dire : %+v", got["g/site"])
	}
}

// Une organisation GitLab ou Forgejo entière couvre ses dépôts comme une organisation GitHub, et
// chaque organisation du jeton qui ne l'est pas encore est proposée (plan du tour 7, parcours 2).
func TestRepoGroupsForges(t *testing.T) {
	cat := store.RepoCatalog{Repos: []store.CatalogRepo{
		{FullName: "infra/deploy", URL: "https://codeberg.org/infra/deploy.git", Forge: "Forgejo codeberg.org"},
		{FullName: "infra/site", URL: "https://codeberg.org/infra/site.git", Forge: "Forgejo codeberg.org"},
		{FullName: "plate/sous/k8s", URL: "https://gitlab.exemple.fr/plate/sous/k8s.git", Forge: "GitLab gitlab.exemple.fr"},
		{FullName: "plate/web", URL: "https://gitlab.exemple.fr/plate/web.git", Forge: "GitLab gitlab.exemple.fr"},
		{FullName: "infra/gh"},
	}}
	if got := RepoGroups("", cat); len(got) != 3 || got[0].Line != "forgejo:infra/*" || got[0].Repos != 2 || got[1].Line != "gitlab:plate/*" || got[2].Line != "github:infra/*" {
		t.Errorf("organisations proposées : %+v", got)
	}
	lines := "forgejo:infra/*\ngitlab:plate/sous/*"
	got := map[string]RepoChoice{}
	for _, c := range RepoChoices(lines, cat) {
		got[c.FullName] = c
	}
	if got["infra/deploy"].Group != "forgejo:infra/*" || got["plate/sous/k8s"].Group != "gitlab:plate/sous/*" || got["plate/web"].Group != "" || got["infra/gh"].Group != "" {
		t.Errorf("dépôts couverts : %+v", got)
	}
	if g := RepoGroups(lines, cat); len(g) != 2 || g[0].Line != "gitlab:plate/*" || g[0].Repos != 1 {
		t.Errorf("une organisation déjà suivie n'est plus proposée : %+v", g)
	}
	if _, err := validateRepoLines("forgejo:infra/*\ngitlab:plate/sous/*\ngithub:o/*"); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"forgejo:infra/sous/*", "gitlab:plate", "forgejo:*"} {
		if _, err := validateRepoLines(bad); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
}

func TestPickReposAddsAndRemovesOnlyCatalogRepos(t *testing.T) {
	lines := "infra=https://github.com/o/infra.git@main\nlocal=/srv/gitops\nforge=https://gitlab.com/o/x.git"
	got := PickRepos(lines, catalog, []string{"o/gitops", "autre/infra"})
	want := "local=/srv/gitops\nforge=https://gitlab.com/o/x.git\ngitops=https://github.com/o/gitops.git@prod\ninfra=https://github.com/autre/infra.git@main"
	if got != want {
		t.Fatalf("obtenu :\n%s\nattendu :\n%s", got, want)
	}
	// les noms en double sont préfixés par l'organisation, et la liste reste valide
	got = PickRepos(lines, catalog, []string{"o/infra", "autre/infra"})
	if !strings.Contains(got, "infra=https://github.com/o/infra.git@main") || !strings.Contains(got, "autre-infra=https://github.com/autre/infra.git@main") {
		t.Fatalf("%s", got)
	}
	if _, err := validateRepoLines(got); err != nil {
		t.Fatal(err)
	}
	// un nom hors de la liste du jeton n'est jamais ajouté
	if got := PickRepos("", catalog, []string{"pirate/x"}); got != "" {
		t.Errorf("%q", got)
	}
}

func TestImageSuggestions(t *testing.T) {
	seen := []store.SeenImage{
		{Image: "harbor.x/calebasse/api:1.2"},
		{Image: "harbor.x/calebasse/web@sha256:abc"},
		{Image: "harbor.x/proxy/nginx:1", Own: true},
		{Image: "ghcr.io/moi/outil:2"},
		{Image: "nginx:1.27"},
		{Image: "docker.io/library/redis:7"},
		{Image: "bitnami/redis:7"},
		{Image: "registry.local:5000/app:1"},
		{Image: "deja.fr/p/app:1"},
	}
	got := ImageSuggestions(seen, "deja.fr/p/*")
	var pats []string
	for _, s := range got {
		pats = append(pats, s.Pattern)
	}
	if strings.Join(pats, " ") != "harbor.x/calebasse/* bitnami/* ghcr.io/moi/* registry.local:5000/*" {
		t.Fatalf("%v", pats)
	}
	if got[0].Images != 2 || got[0].Example != "harbor.x/calebasse/api" {
		t.Errorf("%+v", got[0])
	}
}

func TestListValidatorsExplainWithAnExample(t *testing.T) {
	for _, c := range []struct{ key, in, want string }{
		{keyRepos, "o/infra", "infra=https://github.com/o/infra.git"},
		{keyRepos, "https://github.com/o/infra", "infra=https://github.com/o/infra.git"},
		{keyRepos, "infra", "attendu organisation/nom"},
		{keyRepos, "/srv/gitops", "nom=/chemin"},
		{keyRepos, "./infra", "nom=/chemin"},
		{keyRepos, "gitops=/srv/gitops", "gitops=/srv/gitops"},
		{keyRepos, "infra/gitops", "gitops=https://github.com/infra/gitops.git"}, // forme courte GitHub, montrée à la saisie
		{keyRepos, "infra=https://user:ghp_x@github.com/o/infra.git", "pas de jeton"},
		{keyRepoMap, "infra", "infra:clusters/prod/=*prod*"},
		{keyOwnImages, "https://harbor.x/calebasse/api:1.2", "sans https://, par exemple harbor.x/calebasse/*"},
		{keyOwnImages, "ghcr.io/moi/app:2", "sans tag"},
		{keyOwnImages, "ghcr.io/moi/*, harbor.x/p/*", "ghcr.io/moi/*\nharbor.x/p/*"},
		{keyOwnImages, "ghcr.io/[moi/*", "motif illisible"},
		{keyOwnImages, "registry.local:5000", "registry.local:5000/*"},
		{keyOwnImages, "10.0.0.5:5000", "10.0.0.5:5000/*"},
		{keyOwnImages, "nginx:1.25", "sans tag"},
		{keyOwnImages, "redis:7", "sans tag"},
		{keyOwnImages, "registry.local:5000/app:1", "par exemple registry.local:5000/*"},
		{keyFeeds, "oss-security", "par exemple https://"},
	} {
		f, _ := Lookup(c.key)
		v, err := Validate(f, c.in)
		got := v
		if err != nil {
			got = err.Error()
		}
		if !strings.Contains(got, c.want) {
			t.Errorf("%s %q : %q, attendu %q", c.key, c.in, got, c.want)
		}
	}
}
