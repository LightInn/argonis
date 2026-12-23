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

var bumpParams = []string{"q", "ignored", paramView, grid.ParamFilter}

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
	return grid.Schema[store.Bump]{
		{Key: "depot", Label: "Dépôt", Kind: grid.Enum, Choices: distinct(scope), Text: scope},
		{Key: "genre", Label: labelKind, Kind: grid.Enum, Choices: distinct(kind), Text: kind},
		{Key: "composant", Label: "Composant", Kind: grid.Text, Text: func(b store.Bump) string { return b.Name }},
		{Key: "fichier", Label: "Fichier", Kind: grid.Text, Text: func(b store.Bump) string { return b.File }},
	}
}

// bumpList prépare la barre et rend les montées que l'adresse demande.
func bumpList(q url.Values, bumps []store.Bump) (gridView, []store.Bump) {
	const path = "/bumps"
	schema := bumpSchema(bumps)
	rules := schema.Parse(q)
	query := strings.TrimSpace(q.Get("q"))
	view := q.Get(paramView)
	st := grid.State{Path: path, Query: q}
	presets := bumpPresets(bumps)
	chips := schema.Chips(st, rules)
	bar := grid.Bar{Path: path, Tabs: st.Tabs(presets), Chips: chips, Menus: schema.Menus(st, rules), Query: query, Keep: st.Hidden("q")}
	if len(chips) > 0 || query != "" {
		bar.Clear = st.Href(nil, "q", grid.ParamFilter)
	}
	match := schema.Matcher(rules)
	needle := strings.ToLower(query)
	kept := make([]store.Bump, 0, len(bumps))
	for _, b := range bumps {
		ofView := view == "" || b.Type == view
		if ofView && (match == nil || match(b)) && strings.Contains(strings.ToLower(b.Name+" "+b.File+" "+b.Scope), needle) {
			kept = append(kept, b)
		}
	}
	return gridView{Bar: bar}, kept
}

// bumpPresets : « Tout », puis une vue par type de montée présent.
func bumpPresets(bumps []store.Bump) []grid.Preset {
	counts := map[string]int{}
	for _, b := range bumps {
		counts[b.Type]++
	}
	presets := make([]grid.Preset, 0, 1+len(counts))
	presets = append(presets, grid.Preset{Label: labelAll, Set: url.Values{paramView: {""}}, Count: len(bumps)})
	for _, t := range slices.Sorted(maps.Keys(counts)) {
		presets = append(presets, grid.Preset{Label: t, Set: url.Values{paramView: {t}}, Count: counts[t]})
	}
	return presets
}
