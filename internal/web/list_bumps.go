package web

// « Versions » sur le moteur commun : une vue par type de montée présent, recherche et filtres.

import (
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/web/grid"
)

var bumpParams = []string{"q", "ignored", grid.ParamFilter, grid.ParamSort}

const (
	fieldType      = "type"
	fieldRepo      = "depot"
	fieldComponent = "composant"
)

var bumpColumns = []grid.Column{
	{Key: fieldComponent, Label: "Composant", Field: fieldComponent},
	{Key: "version", Label: "Version"},
	{Key: fieldType, Label: "Montée", Field: fieldType},
	{Key: fieldRepo, Label: "Dépôt", Field: fieldRepo},
}

var bumpLegacy = legacy{paramView: func(v string) []grid.Rule {
	if v == "" {
		return nil
	}
	return []grid.Rule{{Field: fieldType, Op: grid.Is, Value: v}}
}}

func bumpSchema(bumps []store.Bump) grid.Schema[store.Bump] {
	distinct := func(of func(store.Bump) string) []grid.Choice {
		var values []string
		for _, b := range bumps {
			if v := of(b); v != "" && !slices.Contains(values, v) {
				values = append(values, v)
			}
		}
		slices.Sort(values)
		return choices(values)
	}
	scope := func(b store.Bump) string { return b.Scope }
	kind := func(b store.Bump) string { return b.Kind }
	level := func(b store.Bump) string { return b.Type }
	return grid.Schema[store.Bump]{
		{Key: fieldType, Label: "Type de montée", Kind: grid.Enum, Choices: distinct(level), Text: level},
		{Key: fieldRepo, Label: "Dépôt", Kind: grid.Enum, Choices: distinct(scope), Text: scope},
		{Key: "genre", Label: labelKind, Kind: grid.Enum, Choices: distinct(kind), Text: kind},
		{Key: fieldComponent, Label: "Composant", Kind: grid.Text, Text: func(b store.Bump) string { return b.Name }},
		{Key: "fichier", Label: "Fichier", Kind: grid.Text, Text: func(b store.Bump) string { return b.File }},
	}
}

// bumpList prépare la barre et rend les montées que l'adresse demande.
func bumpList(q url.Values, bumps []store.Bump) (gridView, []store.Bump) {
	const path = "/bumps"
	schema := bumpSchema(bumps)
	rules := schema.Parse(q)
	query := strings.TrimSpace(q.Get("q"))
	st := grid.State{Path: path, Query: q}
	presets := bumpPresets(bumps)
	chips := schema.Chips(st, rules)
	bar := grid.Bar{Path: path, Tabs: st.Tabs(presets, rules), Chips: chips, Menus: schema.Menus(st, rules), Query: query, Keep: st.Hidden("q")}
	if len(chips) > 0 || query != "" {
		bar.Clear = st.Href(nil, "q", grid.ParamFilter)
	}
	needle := strings.ToLower(query)
	found := make([]store.Bump, 0, len(bumps))
	for _, b := range bumps {
		if strings.Contains(strings.ToLower(b.Name+" "+b.File+" "+b.Scope), needle) {
			found = append(found, b)
		}
	}
	order := schema.ParseSort(q)
	return gridView{Bar: bar, Heads: schema.Heads(st, order, bumpColumns)}, schema.Apply(found, rules, order)
}

// bumpPresets : « Tout », puis une vue par type de montée présent.
func bumpPresets(bumps []store.Bump) []grid.Preset {
	counts := map[string]int{}
	for _, b := range bumps {
		counts[b.Type]++
	}
	presets := make([]grid.Preset, 0, 1+len(counts))
	presets = append(presets, grid.Preset{Label: labelAll, Count: len(bumps)})
	for _, t := range slices.Sorted(maps.Keys(counts)) {
		presets = append(presets, grid.Rules(t, counts[t], grid.Rule{Field: fieldType, Op: grid.Is, Value: t}))
	}
	return presets
}
