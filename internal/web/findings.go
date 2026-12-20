package web

import (
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// findingGroup : une ligne de la liste des failles. La même faille, sur le même paquet à
// la même version, se répète d'une cible à l'autre (une image déployée dix fois) : elle
// tient en une ligne, et ses cibles se lisent au dépliage.
type findingGroup struct {
	First   store.Finding   // le constat le plus prioritaire du groupe
	Members []store.Finding // tous les constats du groupe, dans l'ordre de la liste
	New     bool            // au moins un constat est apparu depuis moins de 24 h
}

// More : les cibles du groupe en plus de la première.
func (g findingGroup) More() int { return len(g.Members) - 1 }

type findingKey struct{ vuln, eco, pkg, version string }

// findingGroups range une page de constats en lignes. Sur la fiche d'une cible, chaque
// constat garde sa ligne : la cible est déjà dans le titre.
// Le regroupement se fait dans la page lue (groupedPageSize constats) : l'ordre de priorité est gardé,
// et un groupe coupé par la pagination reprend sur la page suivante.
func findingGroups(fs []store.Finding, f store.FindingFilter, now time.Time) []findingGroup {
	out := make([]findingGroup, 0, len(fs))
	split := f.TargetID != ""
	idx := make(map[findingKey]int, len(fs))
	for _, x := range fs {
		k := findingKey{x.VulnID, x.Ecosystem, x.Package, x.Version}
		i, ok := idx[k]
		if split || !ok {
			i = len(out)
			idx[k] = i
			out = append(out, findingGroup{First: x})
		}
		g := &out[i]
		g.Members = append(g.Members, x)
		g.New = g.New || isNew(x.FirstSeen, now)
	}
	return out
}

// isNew : apparu depuis moins de 24 h.
func isNew(t, now time.Time) bool { return !t.IsZero() && now.Sub(t) < 24*time.Hour }
