package store

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
)

// État d'une machine pour le résumé du parc. Une machine n'en a qu'un, le premier qui
// s'applique dans cet ordre : des signaux à regarder, un contrôle non vérifié, une
// référence à valider, surveillée avec des éléments qui attendent encore, sinon saine. Jamais
// « saine » sans un passage complet et récent.
const (
	StateWatch      = "watch"      // signaux ouverts ou en cours
	StateUnverified = "unverified" // jamais contrôlée, passage raté, incomplet, impossible ou trop ancien
	StatePending    = "pending"    // référence à valider
	// StateMonitored : chaque contrôle a sa référence validée, mais des éléments (laissés non
	// cochés, ou ajoutés depuis) attendent encore ; s'ils changent, un signal le dit.
	StateMonitored = "monitored"
	StateHealthy   = "healthy" // contrôle complet, référence validée, aucun signal
)

// StaleAfter : un passage plus ancien ne permet plus de dire une machine vérifiée.
const StaleAfter = 36 * time.Hour

// Verified dit si le dernier passage permet de dire la machine vérifiée : réussi, complet,
// sans contrôle impossible, et récent. Un contrôle indisponible (rien à lire ici) n'empêche pas.
func (n IntrusionNode) Verified(now time.Time) bool {
	r := n.LastRun
	return r != nil && r.OK && !r.Incomplete && len(r.Unreadable) == 0 && now.Sub(r.FinishedAt) <= StaleAfter
}

// State donne l'état de la machine ; active : ses signaux ouverts ou en cours.
func (n IntrusionNode) State(active int, now time.Time) string {
	switch {
	case active > 0:
		return StateWatch
	case !n.Verified(now):
		return StateUnverified
	case !n.Validated && n.Monitored:
		return StateMonitored
	case !n.Validated:
		return StatePending
	}
	return StateHealthy
}

// Fleet compte les machines par état.
type Fleet struct {
	Healthy, Watch, Unverified, Pending, Monitored int
}

// Add compte une machine dans l'état state.
func (f *Fleet) Add(state string) {
	switch state {
	case StateWatch:
		f.Watch++
	case StateUnverified:
		f.Unverified++
	case StatePending:
		f.Pending++
	case StateMonitored:
		f.Monitored++
	default:
		f.Healthy++
	}
}

// Summary : « 3 machines saines, 1 surveillée, 1 à regarder, 1 non vérifiée, 2 à valider »
// (états vides omis).
func (f *Fleet) Summary() string {
	var parts []string
	add := func(n int, one, many string) {
		if n == 0 {
			return
		}
		w := one
		if n > 1 {
			w = many
		}
		if len(parts) == 0 {
			w = map[bool]string{false: "machine ", true: "machines "}[n > 1] + w
		}
		parts = append(parts, fmt.Sprintf("%d %s", n, w))
	}
	add(f.Healthy, "saine", "saines")
	add(f.Monitored, "surveillée", "surveillées")
	add(f.Watch, "à regarder", "à regarder")
	add(f.Unverified, "non vérifiée", "non vérifiées")
	add(f.Pending, "à valider", "à valider")
	return strings.Join(parts, ", ")
}

// SharedEntry est un élément à regarder présent, identique (même contrôle, même clé, même
// empreinte), dans la référence en attente de plusieurs machines : il se relit une fois.
type SharedEntry struct {
	BaselineEntry

	Nodes []string
}

// SharePending sépare les éléments à regarder des références en attente : ceux que plusieurs
// machines partagent à l'identique (rangés comme SplitPending), et ceux propres à chaque
// machine. Les éléments attendus n'y sont pas : ils restent repliés machine par machine.
func SharePending(byNode map[string][]BaselineEntry) (shared []SharedEntry, own map[string][]BaselineEntry) {
	type id struct{ check, key, fp string }
	nodes := make([]string, 0, len(byNode))
	for n := range byNode {
		nodes = append(nodes, n)
	}
	slices.Sort(nodes)
	seen := map[id]*SharedEntry{}
	var order []id
	for _, n := range nodes {
		review, _ := SplitPending(byNode[n])
		for _, e := range review {
			k := id{e.Check, e.Key, e.Fingerprint}
			if s, ok := seen[k]; ok {
				s.Nodes = append(s.Nodes, n)
				continue
			}
			seen[k] = &SharedEntry{BaselineEntry: e, Nodes: []string{n}}
			order = append(order, k)
		}
	}
	own = map[string][]BaselineEntry{}
	for _, k := range order {
		s := seen[k]
		if len(s.Nodes) > 1 {
			shared = append(shared, *s)
		} else {
			own[s.Nodes[0]] = append(own[s.Nodes[0]], s.BaselineEntry)
		}
	}
	slices.SortStableFunc(shared, func(a, b SharedEntry) int {
		return cmp.Or(cmp.Compare(reviewRank(a.BaselineEntry), reviewRank(b.BaselineEntry)), cmp.Compare(a.Key, b.Key))
	})
	for n := range own {
		own[n], _ = SplitPending(own[n])
	}
	return shared, own
}
