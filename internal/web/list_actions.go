package web

// Les gestes de « À faire » sur le moteur commun (internal/web/grid) : leurs vues (une par
// partie de la page), leurs champs filtrables et la recherche. Le rangement en parties reste
// dans atlas.go.

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/web/grid"
)

// paramView : la partie de « À faire » affichée seule.
const (
	paramView   = "vue"
	paramOffset = "offset" // les listes chargées par tranches
)

// Les vues : la partie de la page où un geste se range.
const (
	viewUrgent  = "urgents"
	viewReady   = "pr"
	viewLater   = "ensuite"
	viewPrepare = "preparer"
	viewUpkeep  = "entretien"
	viewDecided = "decides"
	fieldKind   = "genre"
	fieldPart   = "partie"
	colAction   = "geste"
	colFixes    = "corrige"
	labelPart   = "Partie"
)

var actionViews = []struct{ key, label string }{
	{"", labelAll},
	{viewUrgent, "Urgents"},
	{viewReady, "PR prêtes"},
	{viewLater, "Ensuite"},
	{viewPrepare, "À préparer"},
	{viewUpkeep, "Entretien"},
	{viewDecided, "Décidés"},
}

// actionParams : les paramètres que « À faire » recopie dans ses liens et dans les adresses de
// ses détails chargés à la demande.
var actionParams = []string{"q", grid.ParamFilter, grid.ParamSort}

// actionLegacy : les anciens paramètres (liens de l'Aperçu et des alertes, favoris), en règles.
var actionLegacy = legacy{
	paramView: func(v string) []grid.Rule {
		if !slices.ContainsFunc(actionViews[1:], func(a struct{ key, label string }) bool { return a.key == v }) {
			return nil
		}
		return []grid.Rule{{Field: fieldPart, Op: grid.Is, Value: v}}
	},
	"kind": func(v string) []grid.Rule {
		if v == "" {
			return nil
		}
		return []grid.Rule{{Field: fieldKind, Op: grid.Is, Value: v}}
	},
}

// actionSortSchema : ce par quoi les lignes du tableau se trient.
var actionSortSchema = grid.Schema[actionRow]{
	{Key: colAction, Label: "Geste", Kind: grid.Text, Text: func(r actionRow) string { return strings.ToLower(r.Title) }},
	{Key: fieldKind, Label: labelKind, Kind: grid.Text, Text: func(r actionRow) string { return r.Genre }},
	{Key: "cibles", Label: "Cibles", Kind: grid.Number, Num: func(r actionRow) float64 { return float64(r.Total) }},
	{Key: colFixes, Label: "Corrige", Kind: grid.Number, Num: func(r actionRow) float64 { return float64(r.MaxFix) }},
	{Key: "exploitees", Label: "Urgence", Kind: grid.Number, Num: func(r actionRow) float64 { return float64(r.Exploited) }},
}

var actionColumns = []grid.Column{
	{Key: colAction, Label: "Geste", Field: colAction},
	{Key: fieldKind, Label: labelKind, Field: fieldKind},
	{Key: "ou", Label: "Où", Field: "cibles"},
	{Key: colFixes, Label: "Corrige", Field: colFixes},
	{Key: "urgence", Label: "Urgence", Field: "exploitees"},
	{Key: fieldPart, Label: labelPart},
}

// actionView : la partie d'un geste, dans l'ordre où la page les départage.
func actionView(a *store.Action) string {
	switch {
	case a.Decided():
		return viewDecided
	case a.ReadyToMerge():
		return viewReady
	case a.Urgent:
		return viewUrgent
	case a.ToPrepare():
		return viewPrepare
	case upkeep(a):
		return viewUpkeep
	}
	return viewLater
}

func actionProjects(a *store.Action) string {
	return strings.Join(addProjects(nil, *a), " ")
}

func actionTargets(a *store.Action) string {
	names := make([]string, len(a.Targets))
	for i := range a.Targets {
		names[i] = a.Targets[i].Name
	}
	return strings.Join(names, " ")
}

func actionPackages(a *store.Action) string {
	names := make([]string, 0, 2+len(a.Packages))
	names = append(names, a.Package, a.Image)
	for i := range a.Packages {
		names = append(names, a.Packages[i].Name)
	}
	return strings.TrimSpace(strings.Join(names, " "))
}

// actionSchema : les champs filtrables ; kinds sont les genres présents (nil hors affichage :
// les règles se lisent sans eux).
func actionSchema(kinds []kindCount) grid.Schema[*store.Action] {
	genres := make([]grid.Choice, len(kinds))
	for i, k := range kinds {
		genres[i] = grid.Choice{Value: k.Kind, Label: k.Label}
	}
	bools := []grid.Choice{{Value: yes, Label: labelYes}, {Value: no, Label: labelNo}}
	parts := make([]grid.Choice, 0, len(actionViews)-1)
	for _, v := range actionViews[1:] {
		parts = append(parts, grid.Choice{Value: v.key, Label: v.label})
	}
	return grid.Schema[*store.Action]{
		{Key: fieldPart, Label: labelPart, Kind: grid.Enum, Choices: parts, Text: actionView},
		{Key: fieldKind, Label: labelKind, Kind: grid.Enum, Choices: genres, Text: func(a *store.Action) string { return a.Kind }},
		{Key: "urgent", Label: "Urgent", Kind: grid.Enum, Choices: bools, Text: func(a *store.Action) string { return yesNo(a.Urgent) }},
		{Key: "exploitee", Label: "Faille exploitée", Kind: grid.Enum, Choices: bools, Text: func(a *store.Action) string { return yesNo(a.Exploited > 0) }},
		{Key: "concerne", Label: "Me concerne", Kind: grid.Enum, Choices: bools, Text: func(a *store.Action) string { return yesNo(a.Relevant > 0) }},
		{Key: fieldProject, Label: labelProject, Kind: grid.Text, Text: actionProjects},
		{Key: colTarget, Label: labelTarget, Kind: grid.Text, Text: actionTargets},
		{Key: colPackage, Label: labelPackage, Kind: grid.Text, Text: actionPackages},
		{Key: colFixes, Label: "Failles corrigées", Kind: grid.Number, Num: func(a *store.Action) float64 { return float64(a.Fixes) }},
	}
}

// actionFilter : ce que l'adresse demande de la page.
type actionFilter struct {
	Query string
	rules []grid.Rule
	match func(*store.Action) bool // nil : aucune règle
}

func parseActionFilter(q url.Values) actionFilter {
	schema := actionSchema(nil)
	f := actionFilter{Query: strings.TrimSpace(q.Get("q")), rules: schema.Parse(q)}
	f.match = schema.Matcher(f.rules)
	return f
}

// active : quelque chose restreint la page ; elle montre alors tout ce qui reste, sans pli.
func (f actionFilter) active() bool {
	return f.Query != "" || f.match != nil
}

func (f actionFilter) keeps(a *store.Action) bool {
	if f.match != nil && !f.match(a) {
		return false
	}
	if f.Query == "" {
		return true
	}
	hay := strings.ToLower(strings.Join([]string{a.Title, actionProjects(a), actionTargets(a), actionPackages(a), strings.Join(a.Vulns, " ")}, " "))
	return strings.Contains(hay, strings.ToLower(f.Query))
}

// counted : les genres avec leur nombre de gestes, pour le menu (les puces disent le nom seul).
func counted(kinds []kindCount) []kindCount {
	out := make([]kindCount, len(kinds))
	for i, k := range kinds {
		out[i] = kindCount{k.Kind, fmt.Sprintf("%s (%d)", k.Label, k.N), k.N}
	}
	return out
}

// actionBar : la barre de « À faire » (presets et leurs comptes, puces, « + Filtre ») et les
// en-têtes du tableau.
func actionBar(q url.Values, f actionFilter, counts map[string]int, total int, kinds []kindCount) gridView {
	const path = "/correctifs"
	st := grid.State{Path: path, Query: q}
	// « Tout » compte ce qu'il y a à faire, comme l'en-tête : les décidés sont à part.
	presets := make([]grid.Preset, 0, len(actionViews))
	presets = append(presets, grid.Preset{Label: labelAll, Count: total - counts[viewDecided]})
	for _, v := range actionViews[1:] {
		presets = append(presets, grid.Rules(v.label, counts[v.key], grid.Rule{Field: fieldPart, Op: grid.Is, Value: v.key}))
	}
	chips := actionSchema(kinds).Chips(st, f.rules)
	bar := grid.Bar{
		Path:  path,
		Tabs:  st.Tabs(presets, f.rules),
		Chips: chips,
		Menus: actionSchema(counted(kinds)).Menus(st, f.rules),
		Query: f.Query,
		Keep:  st.Hidden("q"),
	}
	if len(chips) > 0 || f.Query != "" {
		bar.Clear = st.Href(nil, "q", grid.ParamFilter)
	}
	return gridView{Bar: bar, Heads: actionSortSchema.Heads(st, actionSortSchema.ParseSort(q), actionColumns)}
}
