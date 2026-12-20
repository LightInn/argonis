package web

import (
	"context"
	"slices"

	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/store"
)

// vulnVerdict : ce que la fiche d'une faille dit d'un regard, sous son nom. Est-ce que je suis
// concerné, et quel geste la corrige.
type vulnVerdict struct {
	Relevant  int            // cibles où elle vous concerne
	Elsewhere int            // cibles où elle est présente mais masquée (bruit) ou écartée par vous
	Gestes    []store.Action // gestes du plan qui la corrigent, dans l'ordre du plan (trois au plus)
	More      int            // gestes au-delà des trois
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
	for _, a := range plan.Actions {
		if !slices.Contains(a.Vulns, id) {
			continue
		}
		if len(v.Gestes) < 3 {
			v.Gestes = append(v.Gestes, a)
		} else {
			v.More++
		}
	}
	return v, nil
}
