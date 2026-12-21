package web

import (
	"context"
	"slices"
	"strings"

	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/store"
)

// vulnVerdict : ce que la fiche d'une faille dit d'un regard, sous son nom. Est-ce que je suis
// concerné, et quel geste la corrige.
type vulnVerdict struct {
	Relevant  int         // cibles où elle vous concerne
	Elsewhere int         // cibles où elle est présente mais masquée (bruit) ou écartée par vous
	Gestes    []vulnGeste // gestes du plan qui la corrigent, dans l'ordre du plan (trois au plus)
	More      int         // gestes au-delà des trois
	// Mitigate : faute de geste qui la corrige, les atténuations du plan (réduire l'exposition en
	// attendant un correctif) : la première, et le nombre de cibles qu'elles couvrent.
	Mitigate *vulnGeste
	Shielded int
}

// vulnGeste : un geste cité par la fiche, avec son libellé (le projet n'est ajouté que si le
// titre ne le nomme pas déjà).
type vulnGeste struct {
	ID, Label string
}

func gesteOf(a *store.Action) vulnGeste {
	l := a.Title
	if a.Project != "" && !strings.Contains(l, a.Project) {
		l += " (" + a.Project + ")"
	}
	return vulnGeste{a.ID, l}
}

// vulnVerdictOf compte les cibles concernées et cherche, dans le plan d'action (calculé une fois
// par instantané), les gestes qui corrigent la faille.
func (s *Server) vulnVerdictOf(ctx context.Context, id string, found []store.Finding) (vulnVerdict, error) {
	var v vulnVerdict
	rel, other := map[string]bool{}, map[string]bool{}
	for i := range found {
		x := &found[i]
		if x.Relevance == relevance.Relevant && !x.Dismissed() {
			rel[x.TargetID] = true
		} else {
			other[x.TargetID] = true
		}
	}
	for t := range rel {
		delete(other, t)
	}
	v.Relevant, v.Elsewhere = len(rel), len(other)
	plan, err := s.Store.Actions(ctx, "", "")
	if err != nil {
		return v, err
	}
	v.gestes(plan.Actions, id)
	return v, nil
}

// shields : les genres de gestes qui couvrent une faille sans la corriger (fermer, protéger,
// réduire l'exposition). « expose » et « harden » sont store.ActExpose et store.ActHarden, de la
// branche des services de l'hôte : écrits en clair tant qu'elle n'est pas dans main, à remplacer
// par les constantes à sa fusion.
var shields = map[string]bool{store.ActMitigate: true, "expose": true, "harden": true}

// gestes range les gestes du plan qui citent la faille : ceux qui la corrigent d'abord ; les
// atténuations (réduire l'exposition) seulement à défaut, car elles n'en corrigent aucune.
func (v *vulnVerdict) gestes(actions []store.Action, id string) {
	var mitigate []*store.Action
	for i := range actions {
		a := &actions[i]
		switch {
		case !slices.Contains(a.Vulns, id):
		case shields[a.Kind]: // n'en corrige aucune : seulement à défaut
			mitigate = append(mitigate, a)
		case len(v.Gestes) < 3:
			v.Gestes = append(v.Gestes, gesteOf(a))
		default:
			v.More++
		}
	}
	if len(v.Gestes) == 0 && len(mitigate) > 0 {
		g := gesteOf(mitigate[0])
		v.Mitigate = &g
		for _, a := range mitigate {
			v.Shielded += len(a.Targets)
		}
	}
}
