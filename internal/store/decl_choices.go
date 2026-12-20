package store

import (
	"context"
	"slices"
	"strings"
)

// DeclChoice : une image (ou un chart) écrite dans plusieurs fichiers des dépôts, sans qu'Argonis
// sache lequel déploie quelle cible (aucune release Flux, règle ni nom de cluster ne tranche).
// C'est la seule question à poser pour le rattachement des dépôts aux cibles.
type DeclChoice struct {
	Name    string
	Files   []DeclFile
	Options []TargetOption
}

// DeclFile est un fichier qui déclare la version.
type DeclFile struct{ Repo, File string }

// TargetOption est une cible (ou un cluster) à laquelle réserver un fichier : Glob est écrit
// dans la règle, Label montré.
type TargetOption struct{ Glob, Label string }

// DeclChoices liste les déclarations ambiguës des actions en cours.
func (s *Store) DeclChoices(ctx context.Context) ([]DeclChoice, error) {
	plan, err := s.Actions(ctx, "", "")
	if err != nil {
		return nil, err
	}
	byName := map[string]*declAcc{}
	var order []string
	for _, a := range plan.Actions {
		if !a.DeclAmbiguous || len(a.Declared) < 2 {
			continue
		}
		name := a.Declared[0].Name
		acc := byName[name]
		if acc == nil {
			acc = &declAcc{c: DeclChoice{Name: name}}
			byName[name] = acc
			order = append(order, name)
		}
		acc.add(a)
	}
	out := make([]DeclChoice, 0, len(order))
	for _, n := range order {
		acc := byName[n]
		acc.c.Options = targetOptions(acc.targets)
		out = append(out, acc.c)
	}
	return out, nil
}

// declAcc réunit les fichiers et les cibles d'une image déclarée plusieurs fois.
type declAcc struct {
	c       DeclChoice
	targets []ActionTarget
}

func (acc *declAcc) add(a Action) {
	for _, d := range a.Declared {
		if f := (DeclFile{Repo: d.Repo, File: d.File}); !slices.Contains(acc.c.Files, f) {
			acc.c.Files = append(acc.c.Files, f)
		}
	}
	for _, t := range a.Targets {
		if !slices.ContainsFunc(acc.targets, func(u ActionTarget) bool { return u.ID == t.ID }) {
			acc.targets = append(acc.targets, t)
		}
	}
}

// targetOptions : les clusters (nœuds) quand les cibles en ont de différents, sinon les cibles
// elles-mêmes par leur nom.
func targetOptions(ts []ActionTarget) []TargetOption {
	nodes := map[string]bool{}
	for _, t := range ts {
		nodes[t.Node] = true
	}
	var out []TargetOption
	seen := map[string]bool{}
	for _, t := range ts {
		o := TargetOption{Glob: t.Name, Label: t.Name}
		if len(nodes) > 1 && t.Node != "" {
			o = TargetOption{Glob: t.Node, Label: t.Node}
		} else if t.Node != "" {
			o.Label = t.Node + " / " + t.Name
		}
		if o.Glob == "" || seen[strings.ToLower(o.Glob)] {
			continue
		}
		seen[strings.ToLower(o.Glob)] = true
		out = append(out, o)
	}
	return out
}
