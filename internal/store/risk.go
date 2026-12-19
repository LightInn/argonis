package store

import (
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
			name := f.CoolifyName
			if name == "" {
				name = f.TargetName
			}
			idx[f.TargetID] = len(out)
			out = append(out, ProjectRisk{ID: f.TargetID, Name: name, Project: f.CoolifyProject, Node: f.Node, Top: f})
			i = len(out) - 1
		}
		r := &out[i]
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
	slices.SortStableFunc(out, func(a, b ProjectRisk) int {
		for _, d := range []int{b.Urgent - a.Urgent, b.KEV - a.KEV, b.Max - a.Max, b.Total - a.Total} {
			if d != 0 {
				return d
			}
		}
		return 0
	})
	return out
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
