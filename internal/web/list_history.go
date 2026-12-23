package web

// La barre du journal. Son filtrage reste celui de la base (store.HistoryFilter, avec ses
// pages) ; seuls l'affichage des filtres actifs et les paramètres à conserver se préparent ici.

import (
	"maps"
	"slices"

	"github.com/LightInn/argonis/internal/web/grid"
)

type historyBar struct {
	Chips []grid.Chip
	// Search, Form : ce que la recherche et le menu « + Filtre » recopient.
	Search, Form []grid.Hidden
}

// historyFormParams : les filtres que le menu « + Filtre » règle lui-même.
var historyFormParams = []string{"q", paramSeverity, paramNode, paramProject, paramFolder, paramKEV}

func (d historyQuery) bar() historyBar {
	var b historyBar
	chip := func(set bool, key, field, value string) {
		if set {
			b.Chips = append(b.Chips, grid.Chip{Field: field, Op: grid.Is, Value: value, Remove: d.With(key, "")})
		}
	}
	if !d.Day.IsZero() {
		b.Chips = append(b.Chips, grid.Chip{Field: "Jour", Op: grid.Is, Value: dayLabel(d.Day), Remove: d.With(paramPeriod, "7")})
	}
	chip(d.Severity != "", paramSeverity, labelSeverity, severityName(d.Severity))
	chip(d.KEV, paramKEV, "Exploitée", labelYes)
	chip(d.Node != "", paramNode, labelMachine, d.Node)
	chip(d.Project != "", paramProject, labelProject, d.Project)
	chip(d.Folder != "", paramFolder, "Dossier", folderLabel(d.Folder))
	chip(d.Target != "", paramTarget, labelTarget, d.Target)
	chip(d.Package != "", paramPackage, labelPackage, d.Package)
	values := d.values("", "")
	for _, k := range slices.Sorted(maps.Keys(values)) {
		h := grid.Hidden{Name: k, Value: values.Get(k)}
		if k != "q" {
			b.Search = append(b.Search, h)
		}
		if !slices.Contains(historyFormParams, k) {
			b.Form = append(b.Form, h)
		}
	}
	return b
}
