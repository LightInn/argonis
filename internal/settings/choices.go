package settings

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/LightInn/argonis/internal/github"
	"github.com/LightInn/argonis/internal/store"
)

// Aides à la saisie des listes de l'onglet Connecteurs : ce qu'Argonis a vu (dépôts du jeton,
// images de l'inventaire) proposé à cocher plutôt qu'à taper.

// RepoChoice est un dépôt lisible avec le jeton, coché s'il est déjà surveillé.
type RepoChoice struct {
	store.CatalogRepo

	Checked bool
	Group   string // couvert par une ligne github:, gitlab: ou forgejo:organisation/* : la case est inutile
}

// groupPrefix : le préfixe d'un groupe qui couvrirait ce dépôt du jeton (« github: »,
// « gitlab: », « forgejo: »), d'après la forge qui l'a listé.
func groupPrefix(r store.CatalogRepo) string {
	switch {
	case r.URL == "":
		return prefixGitHub
	case strings.HasPrefix(r.Forge, "GitLab"):
		return prefixGitLab
	case strings.HasPrefix(r.Forge, "Forgejo"):
		return prefixForgejo
	}
	return ""
}

// coveredBy : la ligne de groupe qui couvre ce dépôt du jeton ("" : aucune). Un groupe GitLab
// couvre ses sous-groupes.
func coveredBy(r store.CatalogRepo, groups map[string]string) string {
	pre := groupPrefix(r)
	if pre == "" {
		return ""
	}
	path := strings.ToLower(r.FullName)
	for i := strings.Index(path, "/"); i > 0; {
		if l, ok := groups[pre+path[:i]]; ok {
			return l
		}
		if pre != prefixGitLab {
			break
		}
		j := strings.Index(path[i+1:], "/")
		if j < 0 {
			break
		}
		i += 1 + j
	}
	return ""
}

// repoGroups : les lignes de groupe de la liste, par « préfixe:organisation » en minuscules.
func repoGroups(lines string) map[string]string {
	groups := map[string]string{}
	for _, l := range splitLines(lines) {
		if IsRepoGroup(l) {
			groups[strings.ToLower(strings.TrimSuffix(l, "/*"))] = l
		}
	}
	return groups
}

// RepoGroupChoice : une organisation du jeton à suivre entière, dépôts créés ensuite compris.
type RepoGroupChoice struct {
	Line  string // forgejo:infra/*
	Name  string // infra
	Forge string // « Forgejo codeberg.org », vide pour GitHub
	Repos int    // dépôts du jeton dans cette organisation
}

// RepoGroups propose de suivre entière chaque organisation (premier niveau du chemin) des
// dépôts du jeton qui n'est pas déjà suivie ainsi.
func RepoGroups(lines string, cat store.RepoCatalog) []RepoGroupChoice {
	groups := repoGroups(lines)
	var out []RepoGroupChoice
	idx := map[string]int{}
	for _, r := range cat.Repos {
		pre := groupPrefix(r)
		org, _, ok := strings.Cut(r.FullName, "/")
		if pre == "" || !ok || org == "" || coveredBy(r, groups) != "" {
			continue
		}
		key := pre + strings.ToLower(org)
		if i, ok := idx[key]; ok {
			out[i].Repos++
			continue
		}
		idx[key] = len(out)
		out = append(out, RepoGroupChoice{Line: pre + org + "/*", Name: org, Forge: r.Forge, Repos: 1})
	}
	return out
}

// repoRef : le dépôt GitHub (« organisation/nom », en minuscules) d'une ligne de la liste.
func repoRef(line string) string {
	_, loc, ok := strings.Cut(line, "=")
	if !ok {
		return ""
	}
	if i := strings.LastIndex(loc, "@"); i > 0 && !strings.Contains(loc[i:], "/") && strings.Contains(loc[:i], "://") {
		loc = loc[:i]
	}
	if o, r, ok := github.Slug(loc); ok {
		return strings.ToLower(o + "/" + r)
	}
	if strings.Contains(loc, "://") {
		return store.RepoURLKey(loc)
	}
	return ""
}

// RepoChoices présente la liste des dépôts du jeton face aux lignes déjà enregistrées.
func RepoChoices(lines string, cat store.RepoCatalog) []RepoChoice {
	have := map[string]bool{}
	groups := repoGroups(lines)
	for _, l := range splitLines(lines) {
		if ref := repoRef(l); ref != "" {
			have[ref] = true
		}
	}
	out := make([]RepoChoice, 0, len(cat.Repos))
	for _, r := range cat.Repos {
		out = append(out, RepoChoice{CatalogRepo: r, Checked: have[r.Key()], Group: coveredBy(r, groups)})
	}
	return out
}

// InCatalog dit si une ligne de la liste désigne un dépôt lisible avec le jeton : elle a déjà sa
// case cochée, la redire en dessous serait un doublon.
func InCatalog(line string, cat store.RepoCatalog) bool {
	ref := repoRef(line)
	if ref == "" {
		return false
	}
	for _, r := range cat.Repos {
		if r.Key() == ref {
			return true
		}
	}
	return false
}

// PickRepos rend la liste des dépôts après une sélection dans la liste du jeton : les dépôts
// cochés sont ajoutés (nom=https://github.com/organisation/nom.git@branche), ceux décochés
// retirés ; les autres lignes (saisies à la main, dossiers, groupes, autres forges) restent.
func PickRepos(lines string, cat store.RepoCatalog, picked []string) string {
	want := map[string]bool{}
	for _, p := range picked {
		want[strings.ToLower(strings.TrimSpace(p))] = true
	}
	out, names, kept := keptRepoLines(lines, cat, want)
	for _, r := range cat.Repos {
		ref := r.Key()
		if want[ref] && !kept[ref] {
			out = append(out, newRepoLine(r, names))
		}
	}
	return strings.Join(out, "\n")
}

// keptRepoLines : les lignes qui restent (tout sauf les dépôts du jeton décochés), les noms
// qu'elles prennent et les dépôts du jeton qu'elles désignent déjà.
func keptRepoLines(lines string, cat store.RepoCatalog, want map[string]bool) (out []string, names, kept map[string]bool) {
	inCat := map[string]bool{}
	for _, r := range cat.Repos {
		inCat[r.Key()] = true
	}
	names, kept = map[string]bool{}, map[string]bool{}
	for _, l := range splitLines(lines) {
		ref := repoRef(l)
		if inCat[ref] && !want[ref] {
			continue // décoché
		}
		kept[ref] = ref != ""
		name, _, _ := strings.Cut(l, "=")
		names[strings.TrimSpace(name)] = true
		out = append(out, l)
	}
	return out, names, kept
}

// newRepoLine écrit la ligne d'un dépôt coché ; un nom déjà pris est préfixé par l'organisation.
func newRepoLine(r store.CatalogRepo, names map[string]bool) string {
	owner, name := "", r.FullName
	if i := strings.LastIndex(r.FullName, "/"); i >= 0 {
		owner, name = strings.ReplaceAll(r.FullName[:i], "/", "-"), r.FullName[i+1:]
	}
	if names[name] {
		name = owner + "-" + name
	}
	names[name] = true
	u := r.URL
	if u == "" {
		u = "https://github.com/" + r.FullName + ".git"
	}
	l := name + "=" + u
	if r.Branch != "" {
		l += "@" + r.Branch
	}
	return l
}

// ImageSuggestion est un préfixe d'images vu dans l'inventaire, à cocher comme « développé par vous ».
type ImageSuggestion struct {
	Pattern string // « harbor.exemple.fr/mon-equipe/* »
	Images  int    // images vues sous ce préfixe
	Example string // l'une d'elles
}

// maxImageSuggestions borne la liste proposée.
const maxImageSuggestions = 12

// ImageSuggestions propose les registres et préfixes des images vues qui ne sont pas encore
// comptées comme les vôtres (ni par un registre privé, ni par un motif déjà saisi). Les images
// officielles de Docker Hub (« nginx ») n'ont pas de préfixe : jamais proposées.
func ImageSuggestions(seen []store.SeenImage, patterns string) []ImageSuggestion {
	have := map[string]bool{}
	for _, p := range splitPatterns(patterns) {
		have[p] = true
	}
	acc := map[string]*ImageSuggestion{}
	foreign := map[string]bool{}
	for _, im := range seen {
		p := imagePrefix(im.Image)
		if p == "" || have[p] {
			continue
		}
		s := acc[p]
		if s == nil {
			s = &ImageSuggestion{Pattern: p, Example: imageBase(im.Image)}
			acc[p] = s
		}
		s.Images++
		foreign[p] = foreign[p] || !im.Own
	}
	var out []ImageSuggestion
	for p, s := range acc {
		if foreign[p] {
			out = append(out, *s)
		}
	}
	slices.SortFunc(out, func(a, b ImageSuggestion) int {
		return cmp.Or(b.Images-a.Images, strings.Compare(a.Pattern, b.Pattern))
	})
	if len(out) > maxImageSuggestions {
		out = out[:maxImageSuggestions]
	}
	return out
}

// imageBase : l'image sans tag ni condensat.
func imageBase(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		ref = ref[:i]
	}
	return ref
}

// imagePrefix : le registre et le premier espace de noms d'une image, écrits comme elle
// (« harbor.x/projet/* », « ghcr.io/moi/* », « bitnami/* »), ou le registre seul pour
// « registre.x/app ». Rien pour une image officielle de Docker Hub.
func imagePrefix(ref string) string {
	parts := strings.Split(strings.ToLower(imageBase(strings.TrimSpace(ref))), "/")
	if len(parts) < 2 {
		return ""
	}
	host := parts[0]
	if !strings.ContainsAny(host, ".:") && host != "localhost" { // Docker Hub : organisation/nom
		if host == "library" {
			return ""
		}
		return host + "/*"
	}
	hub := host == "docker.io" || host == "index.docker.io" || host == "registry-1.docker.io"
	switch {
	case hub && (len(parts) == 2 || parts[1] == "library"):
		return ""
	case len(parts) == 2:
		return host + "/*"
	}
	return host + "/" + parts[1] + "/*"
}

// splitPatterns lit une liste de motifs (virgules, points-virgules, espaces ou lignes).
func splitPatterns(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == ' ' })
}

// AddPatterns ajoute des motifs cochés à la liste, sans doublon.
func AddPatterns(list string, picked []string) string {
	return mergePatterns(list, strings.Join(picked, "\n"))
}

// RepoMapRule écrit la règle qui réserve un fichier d'un dépôt à une cible.
func RepoMapRule(repo, file, glob string) string {
	return fmt.Sprintf("%s:%s=%s", repo, file, glob)
}
