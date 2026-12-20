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
	SuggestNode      = "node"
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
}

// FleetRules : les règles en vigueur (dossiers, étiquettes), telles que publiées.
func (s *Store) FleetRules(ctx context.Context) (folders, labels string, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT folders, labels FROM fleet_rules WHERE id = 1`).Scan(&folders, &labels)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return folders, labels, err
}

// FolderSuggestions propose les rangements utiles : chacun fait au moins deux parts de la
// flotte (deux dossiers, ou un dossier et des cibles hors de lui) et ajoute au moins une
// règle aux règles en vigueur, sans reprendre un nom de dossier déjà réglé.
func (s *Store) FolderSuggestions(ctx context.Context) ([]RuleSuggestion, error) {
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
	for _, k := range []struct {
		key, title, field string
		value             func(*Target) string
	}{
		{SuggestCoolify, "Un dossier par projet Coolify", fieldProject, func(t *Target) string { return t.CoolifyProject }},
		{SuggestCluster, "Un dossier par cluster Kubernetes", fieldCluster, clusterName},
		{SuggestNamespace, "Un dossier par espace de noms Kubernetes", fieldNamespace, namespaceOf},
		{SuggestNode, "Un dossier par machine", fieldNode, func(t *Target) string { return t.Node }},
	} {
		sg := RuleSuggestion{Key: k.key, Title: k.title}
		counts := map[string]int{}
		for i := range sn.targets {
			v := k.value(&sn.targets[i].Target)
			if !suggestable(v) {
				sg.Left++
				continue
			}
			counts[v]++
		}
		if len(counts) == 0 || len(counts) > maxSuggested || (len(counts) == 1 && sg.Left == 0) {
			continue
		}
		for v, n := range counts {
			sg.Folders = append(sg.Folders, Folder{Name: v, Targets: n})
			if !taken[strings.ToLower(v)] {
				sg.Rules = append(sg.Rules, v+"="+k.field+":"+strings.ToLower(v))
			}
		}
		if len(sg.Rules) == 0 {
			continue
		}
		slices.Sort(sg.Rules)
		slices.SortFunc(sg.Folders, func(a, b Folder) int {
			return cmp.Or(cmp.Compare(b.Targets, a.Targets), strings.Compare(a.Name, b.Name))
		})
		out = append(out, sg)
	}
	return out, nil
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
	all, err := s.FolderSuggestions(ctx)
	if err != nil {
		return RuleSuggestion{}, false, err
	}
	i := slices.IndexFunc(all, func(sg RuleSuggestion) bool { return sg.Key == key })
	if i < 0 {
		return RuleSuggestion{}, false, nil
	}
	return all[i], true, nil
}
