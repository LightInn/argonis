package web

// La liste des constats sur le moteur commun (internal/web/grid) : ses champs filtrables, ses
// presets et leurs comptes, ses colonnes. Le regroupement en lignes reste dans findings.go.

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/impact"
	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/web/grid"
)

// Paramètres d'adresse, champs et libellés communs aux listes.
const (
	paramSeverity  = "severity"
	paramKEV       = "kev"
	paramDays      = "since"
	paramFixable   = "fixable"
	paramNoise     = "noise"
	feedEPSS       = "epss"
	paramRelevance = "relevance"

	fieldMachine = "machine"
	fieldProject = "projet"
	fieldTodo    = "gestes"
	fieldVulns   = "failles"
	fieldCrit    = "critiques"

	labelAll     = "Tout"
	labelMachine = "Machine"
	labelProject = "Projet"
	labelTarget  = "Cible"
	labelPackage = "Paquet"
	labelKind    = "Genre"
	labelTodo    = "Gestes"
	labelVulns   = "Failles"
	labelCrit    = "Critiques"
)

// Valeurs des champs oui/non.
const (
	yes = "oui"
	no  = "non"
	// labelYes, labelNo : les mêmes, tels qu'on les lit.
	labelYes = "Oui"
	labelNo  = "Non"
)

// Les champs de la liste des constats (paramètres f et tri de l'adresse).
const (
	colVuln     = "faille"
	colPackage  = "paquet"
	colTarget   = "cible"
	colSeverity = "gravite"
	colPriority = "priorite"
	colFix      = "correctif"
	colAge      = "age"
)

func yesNo(b bool) string {
	if b {
		return yes
	}
	return no
}

func displayID(f *store.Finding) string {
	if len(f.CVEs) > 0 {
		return f.CVEs[0]
	}
	return f.VulnID
}

func displayTarget(f *store.Finding) string {
	if f.CoolifyName != "" {
		return f.CoolifyName
	}
	return f.TargetName
}

func displayProject(f *store.Finding) string {
	if f.Project != "" {
		return f.Project
	}
	return f.CoolifyProject
}

// severityWeight classe la plus grave en premier dans un tri décroissant.
func severityWeight(f *store.Finding) float64 {
	return float64(len(osv.Severities)-osv.SeverityRank(f.Severity))*100 + f.Score
}

// findingFacets : ce qu'un passage sur les constats relève pour la barre de la liste.
type findingFacets struct {
	counts                      [presetCount]int
	nodes, projects, ecosystems []string
}

// choices : les valeurs rencontrées, triées.
func choices(values []string) []grid.Choice {
	slices.Sort(values)
	out := make([]grid.Choice, len(values))
	for i, v := range values {
		out[i] = grid.Choice{Value: v, Label: v}
	}
	return out
}

func fixedChoices(pairs ...string) []grid.Choice {
	out := make([]grid.Choice, 0, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, grid.Choice{Value: pairs[i], Label: pairs[i+1]})
	}
	return out
}

// findingSchema : les champs filtrables. facets donne les valeurs propres à ce serveur ; sans
// elles (export, pages suivantes), les règles se lisent quand même.
func findingSchema(facets *findingFacets, now time.Time) grid.Schema[*store.Finding] {
	if facets == nil {
		facets = &findingFacets{}
	}
	return append(flawFields(), placeFields(facets, now)...)
}

// flawFields : ce qui tient à la faille elle-même.
func flawFields() grid.Schema[*store.Finding] {
	yesNoChoices := fixedChoices(yes, labelYes, no, labelNo)
	impacts := make([]grid.Choice, len(impact.All))
	for i, t := range impact.All {
		impacts[i] = grid.Choice{Value: t.Code, Label: t.Label}
	}
	statuses := make([]grid.Choice, len(store.Statuses))
	for i, st := range store.Statuses {
		statuses[i] = grid.Choice{Value: st, Label: store.StatusLabel(st)}
	}
	return grid.Schema[*store.Finding]{
		{
			Key: colSeverity, Label: "Gravité", Kind: grid.Enum, Num: severityWeight,
			Text:    func(f *store.Finding) string { return strings.ToLower(f.Severity) },
			Choices: fixedChoices("critical", "Critique", "high", "Haute", "medium", "Moyenne", "low", "Basse", "unknown", "Inconnue"),
		},
		{
			Key: colPriority, Label: "Priorité", Kind: grid.Enum,
			Num:  func(f *store.Finding) float64 { return float64(f.Priority) },
			Text: func(f *store.Finding) string { return store.PriorityLevel(f.Priority) },
			Choices: fixedChoices(store.PriorityUrgent, "Urgente", store.PriorityHigh, "Haute",
				store.PriorityMedium, "Moyenne", store.PriorityLow, "Basse"),
		},
		{
			Key: colFix, Label: "Correctif publié", Kind: grid.Enum, Choices: yesNoChoices,
			Num: func(f *store.Finding) float64 {
				if f.Fixed != "" {
					return 1
				}
				return 0
			},
			Text: func(f *store.Finding) string { return yesNo(f.Fixed != "") },
		},
		{
			Key: "exploitee", Label: "Exploitée en vrai", Kind: grid.Enum, Choices: yesNoChoices,
			Text: func(f *store.Finding) string { return yesNo(f.KEV) },
		},
		{
			Key: "impact", Label: "Impact", Kind: grid.Enum, Choices: impacts,
			Text: func(f *store.Finding) string { return f.Impact },
		},
		{
			Key: "suivi", Label: "Suivi", Kind: grid.Enum, Choices: statuses,
			Text: func(f *store.Finding) string {
				if f.Status == "" {
					return store.StatusOpen
				}
				return f.Status
			},
		},
	}
}

// placeFields : où elle est, et depuis quand.
func placeFields(facets *findingFacets, now time.Time) grid.Schema[*store.Finding] {
	return grid.Schema[*store.Finding]{
		{
			Key: fieldMachine, Label: labelMachine, Kind: grid.Enum, Choices: choices(facets.nodes),
			Text: func(f *store.Finding) string { return f.Node },
		},
		{Key: fieldProject, Label: labelProject, Kind: grid.Enum, Choices: choices(facets.projects), Text: displayProject},
		{Key: colTarget, Label: labelTarget, Kind: grid.Text, Text: displayTarget},
		{Key: colPackage, Label: labelPackage, Kind: grid.Text, Text: func(f *store.Finding) string { return f.Package }},
		{Key: colVuln, Label: "Identifiant", Kind: grid.Text, Text: displayID},
		{
			Key: "ecosysteme", Label: "Écosystème", Kind: grid.Enum, Choices: choices(facets.ecosystems),
			Text: func(f *store.Finding) string { return f.Ecosystem },
		},
		{Key: "score", Label: "Score CVSS", Kind: grid.Number, Num: func(f *store.Finding) float64 { return f.Score }},
		{Key: feedEPSS, Label: "EPSS (%)", Kind: grid.Number, Num: func(f *store.Finding) float64 { return f.EPSS * 100 }},
		{
			Key: colAge, Label: "Vue depuis (jours)", Kind: grid.Number,
			Num: func(f *store.Finding) float64 { return now.Sub(f.FirstSeen).Hours() / 24 },
		},
	}
}

// Les presets : les filtres qu'avait la page, devenus des vues.
const (
	presetMine = iota
	presetUrgent
	presetExploited
	presetNew
	presetFix
	presetWaiting
	presetDismissed
	presetNoise
	presetAll
	presetCount
)

var findingPresets = [presetCount]struct {
	label string
	set   url.Values
}{
	presetMine:      {"Me concernent", nil},
	presetUrgent:    {"Urgentes", url.Values{"priority": {store.PriorityUrgent}}},
	presetExploited: {"Exploitées", url.Values{paramKEV: {"1"}}},
	presetNew:       {"Nouvelles", url.Values{paramDays: {"7"}}},
	presetFix:       {"Avec correctif", url.Values{paramFixable: {"1"}}},
	presetWaiting:   {"Sans correctif", url.Values{paramFixable: {"0"}}},
	presetDismissed: {"Écartées", url.Values{"dismissed": {"1"}}},
	presetNoise:     {"Bruit", url.Values{paramRelevance: {paramNoise}}},
	presetAll:       {labelAll, url.Values{paramRelevance: {periodAll}}},
}

// presetBits : les presets où tombe un constat. Le reflet exact du filtre du store
// (TestPresetCounts le vérifie).
func presetBits(f *store.Finding, since time.Time, urgent int) uint16 {
	if f.Dismissed() {
		if f.Relevance == relevance.Relevant {
			return 1 << presetDismissed
		}
		return 0
	}
	bits := uint16(1 << presetAll)
	if relevance.Noise(f.Relevance) {
		return bits | 1<<presetNoise
	}
	if f.Relevance != relevance.Relevant {
		return bits
	}
	set := func(preset int, in bool) {
		if in {
			bits |= 1 << preset
		}
	}
	set(presetMine, true)
	set(presetUrgent, f.Priority >= urgent)
	set(presetExploited, f.KEV)
	set(presetNew, !f.FirstSeen.Before(since))
	set(presetFix, f.Fixed != "")
	set(presetWaiting, f.Fixed == "")
	return bits
}

// facetsOf compte, en un passage, les failles de chaque preset (une par faille, paquet et
// version, comme le titre de la page) et relève les valeurs des menus.
func (s *Server) facetsOf(ctx context.Context, target string, now time.Time) (*findingFacets, error) {
	g := newRowGrouper(0, 0, now)
	rows := make(map[uint64]uint16, 1024)
	since := now.AddDate(0, 0, -focusDays)
	urgent := store.MinPriority(store.PriorityUrgent)
	nodes, projects, ecosystems := map[string]bool{}, map[string]bool{}, map[string]bool{}
	err := s.Store.EachFinding(ctx, store.FindingFilter{TargetID: target, All: true}, func(f *store.Finding) {
		rows[g.rowKey(f)] |= presetBits(f, since, urgent)
		nodes[f.Node] = true
		ecosystems[f.Ecosystem] = true
		if p := displayProject(f); p != "" {
			projects[p] = true
		}
	})
	if err != nil {
		return nil, err
	}
	out := &findingFacets{}
	for _, bits := range rows {
		for i := range out.counts {
			if bits&(1<<i) != 0 {
				out.counts[i]++
			}
		}
	}
	keys := func(m map[string]bool) []string {
		ks := make([]string, 0, len(m))
		for k := range m {
			ks = append(ks, k)
		}
		return ks
	}
	out.nodes, out.projects, out.ecosystems = keys(nodes), keys(projects), keys(ecosystems)
	return out, nil
}

// gridView : la barre et les colonnes d'une liste.
type gridView struct {
	Bar   grid.Bar
	Heads []grid.Head
	// Sev : la barre fusionnée des gravités de la liste affichée (dessin « sevbar » d'atlas.js)
	// et sa légende, qui filtre d'un clic.
	Sev     []sevShare
	SevMeta string
}

// sevShare : une part de la barre des gravités.
type sevShare struct {
	Class, Label, Href string
	N                  int
}

var findingColumns = []grid.Column{
	{Key: "faille", Label: "Faille", Field: colVuln},
	{Key: "paquet", Label: labelPackage, Field: colPackage},
	{Key: "ou", Label: "Où", Field: colTarget},
	{Key: "gravite", Label: "Gravité", Field: colSeverity},
	{Key: "priorite", Label: "Priorité", Field: colPriority},
	{Key: "correctif", Label: "Correctif", Field: colFix},
	{Key: "vue", Label: "Vue", Field: colAge},
}

// findingParams : les paramètres que la liste des constats recopie dans ses liens.
var findingParams = []string{"q", paramSeverity, "priority", paramKEV, paramDays, paramFixable, "dismissed", paramRelevance, "fold", grid.ParamFilter, grid.ParamSort}

// failleParams : la page Failles garde en plus la cible d'une adresse ancienne.
var failleParams = append(slices.Clone(findingParams), paramTarget)

// listQuery : de l'adresse, les seuls paramètres de la liste, plus le dossier et l'étiquette
// que le serveur applique. Rien d'autre n'est recopié dans la page : une adresse forgée n'y
// écrit pas, et une session limitée à un dossier n'y lit pas le nom d'un autre.
func listQuery(ctx context.Context, q url.Values, params []string) url.Values {
	out := scopeValues(store.FolderScope(ctx), store.LabelScope(ctx))
	for _, k := range params {
		for _, v := range q[k] {
			if v != "" {
				out.Add(k, v)
			}
		}
	}
	return out
}

// findingView prépare la barre et les colonnes. path : la page (Failles ou une cible) ; q :
// ses paramètres ; sev : les failles affichées par gravité.
func findingView(path string, q url.Values, f store.FindingFilter, facets *findingFacets, sev sevCounts, now time.Time) gridView {
	st := grid.State{Path: path, Query: q}
	schema := findingSchema(facets, now)
	rules := schema.Parse(q)
	presets := make([]grid.Preset, presetCount)
	for i, p := range findingPresets {
		presets[i] = grid.Preset{Label: p.label, Set: p.set, Count: facets.counts[i]}
	}
	tabs := st.Tabs(presets)
	var lit url.Values // les paramètres que l'onglet allumé dit déjà
	if i := slices.IndexFunc(tabs, func(t grid.Tab) bool { return t.On }); i >= 0 {
		lit = findingPresets[i].set
	}
	extra, shown := addressChips(st, f, lit, now)
	chips := append(schema.Chips(st, rules), extra...)
	bar := grid.Bar{
		Path:  path,
		Tabs:  tabs,
		Chips: chips,
		Menus: schema.Menus(st, rules),
		Query: f.Query,
		Keep:  st.Hidden("q"),
	}
	if len(chips) > 0 || f.Query != "" {
		bar.Clear = st.Href(nil, append(shown, "q", grid.ParamFilter)...)
	}
	v := gridView{Bar: bar, Heads: schema.Heads(st, schema.ParseSort(q), findingColumns)}
	v.severities(st, rules, sev)
	return v
}

// addressChips : les restrictions portées par l'adresse hors des règles f (liens des alertes,
// favoris d'avant) et que l'onglet allumé ne dit pas. Aucune ne doit agir sans se voir. Rend
// aussi les paramètres montrés, que « Effacer » retire.
func addressChips(st grid.State, f store.FindingFilter, lit url.Values, now time.Time) (chips []grid.Chip, shown []string) {
	chip := func(set bool, param, field, op, value string) {
		if set && st.Query.Has(param) && !lit.Has(param) {
			chips = append(chips, grid.Chip{Field: field, Op: op, Value: value, Remove: st.Href(nil, param)})
			shown = append(shown, param)
		}
	}
	chip(f.TargetID != "", paramTarget, labelTarget, grid.Is, f.TargetID)
	chip(f.Severity != "", paramSeverity, "Gravité", grid.Is, severityName(f.Severity))
	chip(f.Priority != "", "priority", "Priorité", grid.Is, f.Priority+" et plus")
	chip(f.KEVOnly, paramKEV, "Exploitée", grid.Is, labelYes)
	chip(!f.Since.IsZero(), paramDays, "Apparues", "depuis", count(int(now.Sub(f.Since).Hours()/24+0.5), "jour", "jours"))
	chip(f.FixableOnly || f.WaitingOnly, paramFixable, "Correctif publié", grid.Is, frenchBool(f.FixableOnly))
	chip(f.Dismissed, "dismissed", "Écartées", grid.Is, labelYes)
	other := map[string]string{paramNoise: "bruit", periodAll: "tout"}[f.Relevance]
	if f.Relevance == relevance.Unlikely || f.Relevance == relevance.Unused {
		other = relevance.Label(f.Relevance)
	}
	chip(other != "", paramRelevance, "Pertinence", grid.Is, other)
	return chips, shown
}

func frenchBool(b bool) string {
	if b {
		return labelYes
	}
	return labelNo
}

func severityName(s string) string {
	switch s {
	case osv.Critical:
		return "Critique"
	case osv.High:
		return "Haute"
	case osv.Medium:
		return "Moyenne"
	case osv.Low:
		return "Basse"
	}
	return "Inconnue"
}

// sevCounts : les failles par gravité, dans l'ordre d'osv.Severities.
type sevCounts [5]int

func (v *gridView) severities(st grid.State, rules []grid.Rule, sev sevCounts) {
	var parts []int
	for i, n := range sev {
		parts = append(parts, n)
		if n == 0 {
			continue
		}
		rest := url.Values{grid.ParamFilter: {grid.Rule{Field: colSeverity, Op: grid.Is, Value: strings.ToLower(osv.Severities[i])}.Param()}}
		for _, r := range rules {
			if r.Field != colSeverity {
				rest.Add(grid.ParamFilter, r.Param())
			}
		}
		v.Sev = append(v.Sev, sevShare{Class: "sev-" + strings.ToLower(osv.Severities[i]), Label: severityName(osv.Severities[i]), N: n, Href: st.Href(rest, grid.ParamFilter)})
	}
	if len(v.Sev) > 0 {
		v.SevMeta = js(map[string]any{"kind": "sevbar", "parts": parts})
	}
}

// rowSorter : le tri d'une liste de constats autre que par priorité.
type rowSorter struct {
	order grid.Sort
	field grid.Field[*store.Finding]
}

// sorter renvoie le tri demandé ; nil : l'ordre propre à la liste (la priorité).
func sorter(schema grid.Schema[*store.Finding], q url.Values) *rowSorter {
	order := schema.ParseSort(q)
	field, ok := schema.Field(order.Key)
	if !ok || order.Key == colPriority && order.Desc {
		return nil
	}
	return &rowSorter{order, field}
}

// lineSeed : une faille vue au premier passage, avec ce qu'il faut pour ranger sa ligne.
type lineSeed struct {
	row, family uint64
	key         grid.SortKey
}

// rankLines donne à chaque ligne (faille seule ou famille) son rang selon le tri ; l'ordre de
// priorité départage.
func (s *rowSorter) rankLines(seeds []lineSeed, families map[uint64]famState) map[uint64]int {
	lines := make([]lineSeed, 0, len(seeds))
	seen := make(map[uint64]bool, len(seeds))
	for _, seed := range seeds {
		if _, folded := families[seed.family]; folded {
			seed.row = seed.family
		}
		if !seen[seed.row] {
			seen[seed.row] = true
			lines = append(lines, seed)
		}
	}
	slices.SortStableFunc(lines, func(a, b lineSeed) int { return s.order.Compare(a.key, b.key) })
	ranks := make(map[uint64]int, len(lines))
	for i, l := range lines {
		ranks[l.row] = i
	}
	return ranks
}
