package store

import (
	"cmp"
	"slices"
	"time"

	"github.com/LightInn/argonis/internal/osv"
)

// ProjectRisk résume ce qui menace une cible, pour trouver la plus exposée.
type ProjectRisk struct {
	ID       string
	Name     string
	Project  string
	Node     string
	Urgent   int // failles pertinentes urgentes
	KEV      int // exploitées en vrai
	Total    int // failles pertinentes
	Critical int
	High     int
	Max      int // priorité la plus haute
	Exposed  bool
	Top      Finding // le constat le plus pressant
}

// RiskRanking classe les cibles de la plus menacée à la moins menacée, d'après leurs
// failles pertinentes : urgentes d'abord, puis exploitées, puis priorité maximale.
func RiskRanking(fs []Finding) []ProjectRisk {
	idx := map[string]int{}
	var out []ProjectRisk
	for _, f := range fs {
		if f.Noisy() || f.Dismissed() {
			continue
		}
		i, ok := idx[f.TargetID]
		if !ok {
			i = len(out)
			idx[f.TargetID] = i
			out = append(out, ProjectRisk{ID: f.TargetID, Name: cmp.Or(f.CoolifyName, f.TargetName), Project: f.CoolifyProject, Node: f.Node, Top: f})
		}
		out[i].add(f)
	}
	slices.SortStableFunc(out, func(a, b ProjectRisk) int {
		return cmp.Or(cmp.Compare(b.Urgent, a.Urgent), cmp.Compare(b.KEV, a.KEV), cmp.Compare(b.Max, a.Max), cmp.Compare(b.Total, a.Total))
	})
	return out
}

// add compte un constat de la cible.
func (r *ProjectRisk) add(f Finding) {
	r.Total++
	if f.Level() == PriorityUrgent {
		r.Urgent++
	}
	if f.KEV {
		r.KEV++
	}
	switch f.Severity {
	case osv.Critical:
		r.Critical++
	case osv.High:
		r.High++
	}
	r.Exposed = r.Exposed || f.Exposed
	if f.Priority > r.Max {
		r.Max, r.Top = f.Priority, f
	}
}

// NewSince compte et renvoie les constats apparus depuis since, du plus pressant au moins pressant.
func NewSince(fs []Finding, since time.Time) []Finding {
	var out []Finding
	for _, f := range fs {
		if !f.Noisy() && !f.Dismissed() && !f.FirstSeen.IsZero() && !f.FirstSeen.Before(since) {
			out = append(out, f)
		}
	}
	return out // déjà trié par priorité décroissante
}

// DistinctVulns compte les failles distinctes (une faille présente sur 3 cibles compte pour une).
func DistinctVulns(fs []Finding) int {
	seen := map[string]bool{}
	for _, f := range fs {
		seen[f.VulnID] = true
	}
	return len(seen)
}
