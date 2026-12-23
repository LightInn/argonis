package web

// « Projets » à plat : toutes les cibles en un tableau sur le moteur commun, à côté de la vue
// par groupe (la vue par défaut, sans recherche ni filtre).

import (
	"net/url"
	"slices"
	"strings"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/web/grid"
)

const (
	viewTargets = "cibles"
	viewTodo    = "faire"
	viewExposed = "exposees"
	viewFailed  = "echec"
)

var targetViews = []struct{ key, label string }{
	{"", "Par groupe"},
	{viewTargets, "Toutes les cibles"},
	{viewTodo, "Avec un geste"},
	{viewExposed, "Exposées"},
	{viewFailed, "Inventaire en échec"},
}

var targetParams = []string{"q", paramView, grid.ParamFilter, grid.ParamSort}

var targetColumns = []grid.Column{
	{Key: "cible", Label: labelTarget, Field: colTarget},
	{Key: fieldProject, Label: labelProject, Field: fieldProject},
	{Key: fieldMachine, Label: labelMachine, Field: fieldMachine},
	{Key: fieldTodo, Label: labelTodo, Field: fieldTodo},
	{Key: fieldVulns, Label: labelVulns, Field: fieldVulns},
	{Key: fieldCrit, Label: labelCrit, Field: fieldCrit},
	{Key: "expo", Label: "Exposition", Field: "exposee"},
}

type targetRow struct {
	ID, Name, Image, Project, Node, Folder string
	Gestes, Failles, Critiques, Noise      int
	Exposed, Unsure, Used, Failed          bool
}

// targetRows : une ligne par cible, dans l'ordre des groupes (les plus pressants d'abord).
func targetRows(groups []projectGroup) []*targetRow {
	var out []*targetRow
	for _, g := range groups {
		for i := range g.Targets {
			t := &g.Targets[i]
			name := t.CoolifyName
			if name == "" {
				name = t.Name
			}
			out = append(out, &targetRow{
				ID: t.ID, Name: name, Image: t.Image, Project: g.Title, Node: t.Node, Folder: t.Folder,
				Gestes: g.ByID[t.ID], Failles: t.Relevant.Total(), Critiques: t.Relevant.Critical, Noise: t.Noise,
				Exposed: t.Exposed, Unsure: t.ExposureUnsure, Used: t.Origin == store.OriginUsed, Failed: t.SourceError != "",
			})
		}
	}
	return out
}

func (t *targetRow) inView(view string) bool {
	switch view {
	case viewTodo:
		return t.Gestes > 0
	case viewExposed:
		return t.Exposed
	case viewFailed:
		return t.Failed
	}
	return true
}

func targetSchema(rows []*targetRow) grid.Schema[*targetRow] {
	distinct := func(of func(*targetRow) string) []grid.Choice {
		var values []string
		for _, r := range rows {
			if v := of(r); v != "" && !slices.Contains(values, v) {
				values = append(values, v)
			}
		}
		slices.Sort(values)
		return choices(values)
	}
	project := func(t *targetRow) string { return t.Project }
	node := func(t *targetRow) string { return t.Node }
	folder := func(t *targetRow) string { return t.Folder }
	num := func(of func(*targetRow) int) func(*targetRow) float64 {
		return func(t *targetRow) float64 { return float64(of(t)) }
	}
	bools := []grid.Choice{{Value: yes, Label: labelYes}, {Value: no, Label: labelNo}}
	return grid.Schema[*targetRow]{
		{Key: colTarget, Label: labelTarget, Kind: grid.Text, Text: func(t *targetRow) string { return t.Name }},
		{Key: fieldProject, Label: labelProject, Kind: grid.Enum, Choices: distinct(project), Text: project},
		{Key: fieldMachine, Label: labelMachine, Kind: grid.Enum, Choices: distinct(node), Text: node},
		{Key: "dossier", Label: "Dossier", Kind: grid.Enum, Choices: distinct(folder), Text: folder},
		{Key: "image", Label: "Image", Kind: grid.Text, Text: func(t *targetRow) string { return t.Image }},
		{Key: "exposee", Label: "Exposée", Kind: grid.Enum, Choices: bools, Text: func(t *targetRow) string { return yesNo(t.Exposed) }},
		{Key: "telle", Label: "Utilisée telle quelle", Kind: grid.Enum, Choices: bools, Text: func(t *targetRow) string { return yesNo(t.Used) }},
		{Key: fieldTodo, Label: labelTodo, Kind: grid.Number, Num: num(func(t *targetRow) int { return t.Gestes })},
		{Key: fieldVulns, Label: labelVulns, Kind: grid.Number, Num: num(func(t *targetRow) int { return t.Failles })},
		{Key: fieldCrit, Label: labelCrit, Kind: grid.Number, Num: num(func(t *targetRow) int { return t.Critiques })},
	}
}

// targetList remplit la barre de « Projets » et, hors de la vue par groupe, ses lignes.
func (d *projetsData) targetList(q url.Values) {
	const path = "/projets"
	rows := targetRows(d.Groups)
	schema := targetSchema(rows)
	rules := schema.Parse(q)
	query := strings.TrimSpace(q.Get("q"))
	view := q.Get(paramView)
	if !slices.ContainsFunc(targetViews, func(v struct{ key, label string }) bool { return v.key == view }) {
		view = ""
	}
	d.Flat = view != "" || query != "" || len(rules) > 0 || q.Get(grid.ParamSort) != ""
	if d.Flat && view == "" {
		view = viewTargets
		q.Set(paramView, view)
	}
	st := grid.State{Path: path, Query: q}
	presets := targetPresets(rows, len(d.Groups))
	chips := schema.Chips(st, rules)
	tabs := st.Tabs(presets)
	// « Par groupe » n'est pas une liste à plat : la recherche, les filtres et le tri l'en sortiraient.
	tabs[0].Href = st.Href(nil, "q", grid.ParamFilter, grid.ParamSort, paramView)
	d.List = gridView{Bar: grid.Bar{
		Path:  path,
		Tabs:  tabs,
		Chips: chips,
		Menus: schema.Menus(st, rules),
		Query: query,
		Keep:  st.Hidden("q"),
	}}
	if len(chips) > 0 || query != "" {
		d.List.Bar.Clear = st.Href(nil, "q", grid.ParamFilter)
	}
	if !d.Flat {
		return
	}
	order := schema.ParseSort(q)
	d.Rows = schema.Apply(shownTargets(rows, view, query), rules, order)
	d.List.Heads = schema.Heads(st, order, targetColumns)
}

// targetPresets : les vues et leurs comptes ; « Par groupe » compte les groupes.
func targetPresets(rows []*targetRow, groups int) []grid.Preset {
	presets := make([]grid.Preset, len(targetViews))
	for i, v := range targetViews {
		n := groups
		if v.key != "" {
			n = len(shownTargets(rows, v.key, ""))
		}
		presets[i] = grid.Preset{Label: v.label, Set: url.Values{paramView: {v.key}}, Count: n}
	}
	return presets
}

// shownTargets : les cibles d'une vue que la recherche retient.
func shownTargets(rows []*targetRow, view, query string) []*targetRow {
	needle := strings.ToLower(query)
	var out []*targetRow
	for _, r := range rows {
		if r.inView(view) && strings.Contains(strings.ToLower(r.Name+" "+r.Image+" "+r.Project+" "+r.Node), needle) {
			out = append(out, r)
		}
	}
	return out
}
