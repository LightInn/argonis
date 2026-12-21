package store

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"

	"github.com/LightInn/argonis/internal/report"
)

// Rangements proposés : à partir de ce qu'Argonis voit (projets Coolify, clusters, espaces de
// noms, machines), des règles de dossier prêtes à accepter d'un clic, au lieu d'en faire
// écrire les motifs. Rien n'est rangé sans accord : une proposition n'est qu'un texte de règles.

// Clés des rangements proposés.
const (
	SuggestCoolify   = "coolify"
	SuggestCluster   = "cluster"
	SuggestNamespace = "namespace"
	SuggestNSPrefix  = "namespace-prefix" // un dossier par équipe : paiement-api et paiement-jobs ensemble
	SuggestNode      = "node"
	SuggestEnv       = "env" // étiquettes d'environnement (env:prod, env:test)
)

// maxSuggested : au-delà, un rangement ferait trop de dossiers pour être utile d'un clic.
const maxSuggested = 20

// systemNamespaces : les espaces de noms de Kubernetes lui-même, sans projet à y ranger.
var systemNamespaces = []string{"kube-system", "kube-public", "kube-node-lease", "default"}

// RuleSuggestion : un rangement proposé, ses règles et les dossiers qu'il ferait.
type RuleSuggestion struct {
	Key     string
	Title   string
	Rules   []string // lignes « dossier=champ:valeur » à ajouter aux règles
	Folders []Folder // dossiers obtenus, avec leur nombre de cibles
	Left    int      // cibles qu'il laisse sans dossier
	Labels  bool     // règles d'étiquettes (Folders : « valeur → étiquette »), non de dossiers
}

// FleetRules : les règles en vigueur (dossiers, étiquettes), telles que publiées.
func (s *Store) FleetRules(ctx context.Context) (folders, labels string, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT folders, labels FROM fleet_rules WHERE id = 1`).Scan(&folders, &labels)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return folders, labels, err
}

// RuleSuggestions propose les rangements utiles : chacun fait au moins deux parts de la
// flotte (deux dossiers, ou un dossier et des cibles hors de lui) et ajoute au moins une
// règle aux règles en vigueur, sans reprendre un nom de dossier déjà réglé. Rien pour un accès
// limité à un dossier.
func (s *Store) RuleSuggestions(ctx context.Context, sc Scope) ([]RuleSuggestion, error) {
	if sc.Limited { // elles rangent toute la flotte
		return nil, nil
	}
	sn, err := s.snapAll(ctx)
	if err != nil {
		return nil, err
	}
	current, _, err := s.FleetRules(ctx)
	if err != nil {
		return nil, err
	}
	taken := map[string]bool{}
	for _, r := range ParseFleetRules(current) {
		taken[strings.ToLower(r.Name)] = true
	}
	var out []RuleSuggestion
	for _, k := range folderKinds {
		if sg, ok := k.suggest(sn.targets, taken); ok {
			out = append(out, sg)
		}
		if k.key == SuggestNamespace {
			if sg, ok := prefixSuggestion(sn.targets, taken); ok {
				out = append(out, sg)
			}
		}
	}
	if sg, ok := envSuggestion(sn.targets); ok {
		out = append(out, sg)
	}
	return out, nil
}

// Mots qui disent l'environnement d'un nom (espace de noms, projet, machine), pris comme mots
// entiers : « product » n'est pas « prod », « preprod » est un essai.
var (
	prodWords = []string{"prod", "production", "prd", "live"}
	testWords = []string{"test", "tests", "testing", "staging", "stage", "preprod", "recette", "dev", "develop", "preview", "qa", "uat", "sandbox", "demo"}
)

// envOf : l'étiquette d'environnement que suggère un nom ("" : aucune).
func envOf(name string) string {
	words := strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return r < 'a' || r > 'z' })
	switch {
	case slices.ContainsFunc(words, func(w string) bool { return slices.Contains(testWords, w) }):
		return LabelTest
	case slices.ContainsFunc(words, func(w string) bool { return slices.Contains(prodWords, w) }):
		return LabelProd
	}
	return ""
}

// envSuggestion propose env:prod et env:test d'après les noms qui le disent (espace de noms,
// projet, machine), pour les cibles qui n'ont pas encore d'étiquette d'environnement.
func envSuggestion(ts []TargetSummary) (RuleSuggestion, bool) {
	counts := map[envMatch]int{}
	for i := range ts {
		if m, ok := envMatchOf(&ts[i]); ok {
			counts[m]++
		}
	}
	if len(counts) == 0 || len(counts) > maxSuggested {
		return RuleSuggestion{}, false
	}
	sg := RuleSuggestion{Key: SuggestEnv, Title: "Étiqueter l'environnement : env:prod relève la criticité, env:test l'abaisse", Labels: true}
	patterns := map[string][]string{}
	for m, n := range counts {
		patterns[m.label] = append(patterns[m.label], m.field+":"+strings.ToLower(m.value))
		sg.Folders = append(sg.Folders, Folder{Name: m.value + " → " + m.label, Targets: n})
	}
	for _, l := range []string{LabelProd, LabelTest} {
		if p := patterns[l]; len(p) > 0 {
			slices.Sort(p)
			sg.Rules = append(sg.Rules, l+"="+strings.Join(slices.Compact(p), ","))
		}
	}
	sortFolders(sg.Folders)
	return sg, true
}

// envMatch : le nom qui dit l'environnement d'une cible, et le champ où il est lu.
type envMatch struct{ label, field, value string }

// envMatchOf : l'environnement que disent les noms d'une cible sans étiquette d'environnement
// (espace de noms, puis projet, puis machine).
func envMatchOf(t *TargetSummary) (envMatch, bool) {
	if HasLabel(t.Labels, LabelProd) || HasLabel(t.Labels, LabelTest) {
		return envMatch{}, false
	}
	// Le cluster avant le projet et la machine : « prod » et « preprod » disent l'environnement
	// de tous leurs pods d'une règle, là où chaque nœud en demanderait une.
	for _, c := range []struct{ field, value string }{{fieldNamespace, namespaceOf(&t.Target)}, {fieldCluster, clusterName(&t.Target)}, {fieldProject, cmp.Or(t.CoolifyProject, t.Project)}, {fieldNode, t.Node}} {
		if l := envOf(c.value); l != "" && suggestable(c.value) {
			return envMatch{l, c.field, c.value}, true
		}
	}
	return envMatch{}, false
}

// folderKind : une façon de ranger, un dossier par valeur d'un champ.
type folderKind struct {
	key, title, field string
	value             func(*Target) string
}

var folderKinds = []folderKind{
	{SuggestCoolify, "Un dossier par projet Coolify", fieldProject, func(t *Target) string { return t.CoolifyProject }},
	{SuggestCluster, "Un dossier par cluster Kubernetes", fieldCluster, clusterName},
	{SuggestNamespace, "Un dossier par espace de noms Kubernetes", fieldNamespace, namespaceOf},
	{SuggestNode, "Un dossier par machine", fieldNode, func(t *Target) string { return t.Node }},
}

// suggest : le rangement de cette façon, s'il fait au moins deux parts et ajoute une règle
// (taken : les dossiers déjà réglés, en minuscules).
func (k folderKind) suggest(ts []TargetSummary, taken map[string]bool) (RuleSuggestion, bool) {
	sg := RuleSuggestion{Key: k.key, Title: k.title}
	counts := map[string]int{}
	for i := range ts {
		if v := k.value(&ts[i].Target); suggestable(v) {
			counts[v]++
		} else {
			sg.Left++
		}
	}
	if len(counts) == 0 || len(counts) > maxSuggested || (len(counts) == 1 && sg.Left == 0) {
		return sg, false
	}
	for v, n := range counts {
		sg.Folders = append(sg.Folders, Folder{Name: v, Targets: n})
		if !taken[strings.ToLower(v)] {
			sg.Rules = append(sg.Rules, v+"="+k.field+":"+strings.ToLower(v))
		}
	}
	slices.Sort(sg.Rules)
	sortFolders(sg.Folders)
	return sg, len(sg.Rules) > 0
}

// nsPrefix : l'équipe que dit un espace de noms, son nom sans son dernier segment
// (« paiement-api » : « paiement »), une fois ôtés les segments d'environnement de la fin
// (« paiement-api-prod » : « paiement » aussi). Ce qui reste d'un nom équipe-environnement
// est l'équipe (« paiement-prod », « paiement-staging » : « paiement »). Faux : un seul
// segment sans environnement, l'espace est son propre dossier.
func nsPrefix(ns string) (string, bool) {
	segs := strings.Split(ns, "-")
	if slices.Contains(segs, "") {
		return "", false
	}
	env := false
	for len(segs) > 1 && envOf(segs[len(segs)-1]) != "" {
		segs, env = segs[:len(segs)-1], true
	}
	switch {
	case len(segs) >= 2:
		return strings.Join(segs[:len(segs)-1], "-"), true
	case env:
		return segs[0], true
	}
	return "", false
}

// prefixSuggestion : un dossier par préfixe d'espace de noms, quand des espaces partagent leur
// préfixe (une équipe, ses deux espaces) : cinq équipes de deux espaces font cinq dossiers, pas
// dix. Le motif « préfixe-* » range aussi l'espace qu'une équipe créera demain ; un espace
// d'un seul segment (« outils ») garde son nom exact.
func prefixSuggestion(ts []TargetSummary, taken map[string]bool) (RuleSuggestion, bool) {
	sg := RuleSuggestion{Key: SuggestNSPrefix, Title: "Un dossier par préfixe d'espace de noms (une équipe et ses espaces)"}
	var spaces map[string]map[string]int
	spaces, sg.Left = byNSPrefix(ts)
	shared := 0
	for p, by := range spaces {
		n, pats := prefixRule(p, by)
		shared += len(by) - 1
		sg.Folders = append(sg.Folders, Folder{Name: p, Targets: n})
		if !taken[strings.ToLower(p)] {
			sg.Rules = append(sg.Rules, p+"="+strings.Join(pats, ","))
		}
	}
	// Rien à regrouper : c'est le rangement par espace de noms, déjà proposé.
	if shared == 0 || len(spaces) > maxSuggested || (len(spaces) == 1 && sg.Left == 0) {
		return sg, false
	}
	slices.Sort(sg.Rules)
	sortFolders(sg.Folders)
	return sg, len(sg.Rules) > 0
}

// byNSPrefix : les espaces de noms des cibles, par préfixe (préfixe → espace → cibles), et
// les cibles hors de tout espace à ranger.
func byNSPrefix(ts []TargetSummary) (map[string]map[string]int, int) {
	spaces, left := map[string]map[string]int{}, 0
	for i := range ts {
		ns := namespaceOf(&ts[i].Target)
		if !suggestable(ns) {
			left++
			continue
		}
		p, ok := nsPrefix(ns)
		if !ok {
			p = ns
		}
		if spaces[p] == nil {
			spaces[p] = map[string]int{}
		}
		spaces[p][ns]++
	}
	return spaces, left
}

// prefixRule : les cibles d'un préfixe et ses motifs (« préfixe-* », et « préfixe » quand un
// espace porte le préfixe pour nom).
func prefixRule(p string, by map[string]int) (int, []string) {
	n, pats := 0, make([]string, 0, 2)
	for ns, k := range by {
		n += k
		if ns == p { // l'espace « paiement » lui-même, à côté de paiement-api
			pats = append(pats, fieldNamespace+":"+strings.ToLower(p))
		} else {
			pats = append(pats, fieldNamespace+":"+strings.ToLower(p)+"-*")
		}
	}
	slices.Sort(pats)
	return n, slices.Compact(pats)
}

// sortFolders : les plus gros d'abord, puis par nom.
func sortFolders(fs []Folder) {
	slices.SortFunc(fs, func(a, b Folder) int {
		return cmp.Or(cmp.Compare(b.Targets, a.Targets), strings.Compare(a.Name, b.Name))
	})
}

// clusterName : le cluster d'un pod, ou la machine qui le porte quand il n'est pas nommé
// (le motif cluster: retombe alors sur elle).
func clusterName(t *Target) string {
	if c := ClusterOf(t.Deploy); c != "" {
		return c
	}
	if t.Deploy != nil && t.Deploy.Runtime == report.RuntimeKube {
		return t.Node
	}
	return ""
}

func namespaceOf(t *Target) string {
	if t.Deploy == nil || t.Deploy.Runtime != report.RuntimeKube || slices.Contains(systemNamespaces, t.Deploy.Namespace) {
		return ""
	}
	return t.Deploy.Namespace
}

// suggestable : une valeur qui fait un nom de dossier et un motif sans ambiguïté (ni joker, ni
// séparateur de règles).
func suggestable(v string) bool {
	return strings.TrimSpace(v) == v && v != "" && v != NoFolder && len(v) <= maxFolderLen && !strings.ContainsAny(v, "=;,*?\n\r")
}

// Suggestion : le rangement proposé de cette clé (faux : il n'y a rien à proposer).
func (s *Store) Suggestion(ctx context.Context, key string) (RuleSuggestion, bool, error) {
	all, err := s.RuleSuggestions(ctx, WholeFleet)
	if err != nil {
		return RuleSuggestion{}, false, err
	}
	i := slices.IndexFunc(all, func(sg RuleSuggestion) bool { return sg.Key == key })
	if i < 0 {
		return RuleSuggestion{}, false, nil
	}
	return all[i], true, nil
}
