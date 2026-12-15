package web

import (
	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/store"
)

// noiseGroup regroupe, pour une cible, les failles masquées d'un même paquet.
type noiseGroup struct {
	Package, Version, Ecosystem, Where string
	Level                              string
	Reason                             string
	Reasons                            []relevance.Reason
	Counts                             store.Counts
	Findings                           []store.Finding
}

// noiseGroups range les constats masqués par (cible, paquet) : « curl : 36 failles,
// fonctionnalité annexe » tient en une ligne au lieu de 36. L'ordre des constats est conservé.
func noiseGroups(fs []store.Finding) []noiseGroup {
	var out []noiseGroup
	idx := map[string]int{}
	for _, f := range fs {
		key := f.TargetID + "\x00" + f.Ecosystem + "\x00" + f.Package + "\x00" + f.Version + "\x00" + f.Relevance
		i, ok := idx[key]
		if !ok {
			i = len(out)
			idx[key] = i
			where := f.CoolifyName
			if where == "" {
				where = f.TargetName
			}
			g := noiseGroup{Package: f.Package, Version: f.Version, Ecosystem: f.Ecosystem, Where: where, Level: f.Relevance, Reasons: f.Reasons}
			if len(f.Reasons) > 0 {
				g.Reason = f.Reasons[0].Text
			}
			out = append(out, g)
		}
		g := &out[i]
		g.Findings = append(g.Findings, f)
		switch f.Severity {
		case osv.Critical:
			g.Counts.Critical++
		case osv.High:
			g.Counts.High++
		case osv.Medium:
			g.Counts.Medium++
		case osv.Low:
			g.Counts.Low++
		default:
			g.Counts.Unknown++
		}
	}
	return out
}
