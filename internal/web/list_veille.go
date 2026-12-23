package web

// « Veille » sur le moteur commun : les annonces des flux et les avis sans numéro CVE en un seul
// tableau, ce qui touche l'inventaire d'abord.

import (
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/web/grid"
)

var veilleParams = []string{"q", grid.ParamFilter, grid.ParamSort}

const (
	colAnnounce  = "annonce"
	fieldCited   = "concerne"
	fieldSource  = "source"
	fieldDate    = "date"
	natureFeed   = "annonce"
	natureAdvice = "avis"
	labelDate    = "Date"
	labelSource  = "Source"
)

var veilleColumns = []grid.Column{
	{Key: colAnnounce, Label: "Annonce", Field: colAnnounce},
	{Key: fieldNature, Label: labelNature, Field: fieldNature},
	{Key: colPackage, Label: "Vos paquets", Field: colPackage},
	{Key: fieldSource, Label: labelSource, Field: fieldSource},
	{Key: fieldDate, Label: labelDate, Field: fieldDate},
}

// veilleRow : une annonce d'un flux, ou un avis publié sans numéro CVE.
type veilleRow struct {
	Title, Summary, Source string
	Href                   string   // la fiche d'un avis
	Link                   string   // l'annonce, hors du dashboard
	Packages               []string // paquets de l'inventaire cités ou touchés
	Severity               string   // avis seulement
	TargetID, TargetName   string   // avis seulement
	Advice                 bool
	When                   time.Time
}

func (r *veilleRow) nature() string {
	if r.Advice {
		return natureAdvice
	}
	return natureFeed
}

// announcementRow : une entrée de flux.
func announcementRow(a store.Announcement) *veilleRow {
	source := a.Feed
	if u, err := url.Parse(a.Feed); err == nil && u.Host != "" {
		source = u.Host
	}
	return &veilleRow{Title: a.Title, Summary: a.Summary, Source: source, Link: a.Link, Packages: a.Matches, When: a.When()}
}

// adviceRow : un avis de GitHub ou d'un éditeur qui touche une cible, sans numéro CVE.
func adviceRow(f *store.Finding) *veilleRow {
	return &veilleRow{
		Title: f.VulnID, Summary: f.Summary, Source: f.Ecosystem, Href: "/vulns/" + url.PathEscape(f.VulnID),
		Packages: []string{f.Package}, Severity: f.Severity, TargetID: f.TargetID, TargetName: displayTarget(f),
		Advice: true, When: f.FirstSeen,
	}
}

// veilleRows réunit les deux sources : ce qui touche l'inventaire d'abord, puis le plus récent.
// Une annonce qui le cite est dans les deux listes : elle n'est gardée qu'une fois.
func veilleRows(matched, latest []store.Announcement, advice []*store.Finding) []*veilleRow {
	rows := make([]*veilleRow, 0, len(matched)+len(latest)+len(advice))
	seen := make(map[string]bool, len(matched))
	for _, a := range slices.Concat(matched, latest) {
		if !seen[a.ID] {
			seen[a.ID] = true
			rows = append(rows, announcementRow(a))
		}
	}
	for _, f := range advice {
		rows = append(rows, adviceRow(f))
	}
	slices.SortStableFunc(rows, func(a, b *veilleRow) int {
		if mine := len(a.Packages) > 0; mine != (len(b.Packages) > 0) {
			if mine {
				return -1
			}
			return 1
		}
		return b.When.Compare(a.When)
	})
	return rows
}

func veilleSchema(rows []*veilleRow) grid.Schema[*veilleRow] {
	var sources []string
	for _, r := range rows {
		if r.Source != "" && !slices.Contains(sources, r.Source) {
			sources = append(sources, r.Source)
		}
	}
	source := func(r *veilleRow) string { return r.Source }
	return grid.Schema[*veilleRow]{
		{Key: colAnnounce, Label: "Annonce", Kind: grid.Text, Text: func(r *veilleRow) string { return r.Title }},
		{Key: fieldNature, Label: labelNature, Kind: grid.Enum, Choices: fixedChoices(natureFeed, "Annonce d'un flux", natureAdvice, "Avis sans numéro CVE"), Text: (*veilleRow).nature},
		{Key: fieldCited, Label: "Touche vos paquets", Kind: grid.Enum, Choices: fixedChoices(yes, labelYes, no, labelNo), Text: func(r *veilleRow) string { return yesNo(len(r.Packages) > 0) }},
		{Key: colPackage, Label: labelPackage, Kind: grid.Text, Text: func(r *veilleRow) string { return strings.Join(r.Packages, " ") }},
		{Key: fieldSource, Label: labelSource, Kind: grid.Enum, Choices: choices(sources), Text: source},
	}
}

// veilleSort ajoute la date, qui se trie sans se filtrer.
func veilleSort(schema grid.Schema[*veilleRow]) grid.Schema[*veilleRow] {
	return append(slices.Clone(schema), grid.Field[*veilleRow]{Key: fieldDate, Label: labelDate, Kind: grid.Number, Num: func(r *veilleRow) float64 { return float64(r.When.Unix()) }})
}

// veilleList prépare la barre et rend les lignes que l'adresse demande.
func veilleList(q url.Values, rows []*veilleRow) (gridView, []*veilleRow) {
	const path = "/veille"
	schema := veilleSchema(rows)
	rules := schema.Parse(q)
	query := strings.TrimSpace(q.Get("q"))
	st := grid.State{Path: path, Query: q}
	chips := schema.Chips(st, rules)
	bar := grid.Bar{Path: path, Tabs: st.Tabs(veillePresets(schema, rows), rules), Chips: chips, Menus: schema.Menus(st, rules), Query: query, Keep: st.Hidden("q")}
	if len(chips) > 0 || query != "" {
		bar.Clear = st.Href(nil, "q", grid.ParamFilter)
	}
	needle := strings.ToLower(query)
	found := make([]*veilleRow, 0, len(rows))
	for _, r := range rows {
		if strings.Contains(strings.ToLower(r.Title+" "+r.Summary+" "+r.Source+" "+r.TargetName+" "+strings.Join(r.Packages, " ")), needle) {
			found = append(found, r)
		}
	}
	sortable := veilleSort(schema)
	order := sortable.ParseSort(q)
	return gridView{Bar: bar, Heads: sortable.Heads(st, order, veilleColumns)}, sortable.Apply(found, rules, order)
}

// veillePresets : les vues et leurs comptes.
func veillePresets(schema grid.Schema[*veilleRow], rows []*veilleRow) []grid.Preset {
	view := func(label string, rules ...grid.Rule) grid.Preset {
		match := schema.Matcher(rules)
		n := 0
		for _, r := range rows {
			if match(r) {
				n++
			}
		}
		return grid.Rules(label, n, rules...)
	}
	cited := grid.Rule{Field: fieldCited, Op: grid.Is, Value: yes}
	nature := func(v string) grid.Rule { return grid.Rule{Field: fieldNature, Op: grid.Is, Value: v} }
	return []grid.Preset{
		{Label: labelAll, Count: len(rows)},
		view("Annonces sur vos paquets", nature(natureFeed), cited),
		view("Avis sans numéro CVE", nature(natureAdvice)),
	}
}
