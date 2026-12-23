package web

// La liste des constats sur le moteur commun (internal/web/grid) : ses champs filtrables, ses
// presets et leurs comptes, ses colonnes. Le regroupement en lignes reste dans findings.go.

import (
	"context"
	"net/url"
	"slices"
	"strconv"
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

	labelAll      = "Tout"
	labelMachine  = "Machine"
	labelSeverity = "Gravité"
	pathFailles   = "/failles"
	labelProject  = "Projet"
	labelTarget   = "Cible"
	labelPackage  = "Paquet"
	labelKind     = "Genre"
	labelTodo     = "Gestes"
	labelVulns    = "Failles"
	labelCrit     = "Critiques"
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
	colVuln      = "faille"
	colPackage   = "paquet"
	colTarget    = "cible"
	colSeverity  = "gravite"
	colPriority  = "priorite"
	colFix       = "correctif"
	colAge       = "age"
	colExploited = "exploitee"
	colTracking  = "suivi"
	// colRelevance : la pertinence ; colDismissed : écartée par vous.
	colRelevance = "pertinence"
	colDismissed = "ecartee"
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
			Key: colSeverity, Label: labelSeverity, Kind: grid.Enum, Num: severityWeight,
			Text:    func(f *store.Finding) string { return severityKey(f.Severity) },
			Choices: fixedChoices("critical", "Critique", "high", "Haute", "medium", "Moyenne", "low", "Basse", "unknown", "Inconnue"),
		},
		{
			Key: colRelevance, Label: "Pertinence", Kind: grid.Enum,
			Choices: fixedChoices(relevance.Relevant, "Me concerne", relevance.Unlikely, "Peu probable", relevance.Unused, "Non utilisé"),
			Text:    func(f *store.Finding) string { return f.Relevance },
		},
		{
			Key: colDismissed, Label: "Écartée par vous", Kind: grid.Enum, Choices: yesNoChoices,
			Text: func(f *store.Finding) string { return yesNo(f.Dismissed()) },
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
			Key: colExploited, Label: "Exploitée en vrai", Kind: grid.Enum, Choices: yesNoChoices,
			Text: func(f *store.Finding) string { return yesNo(f.KEV) },
		},
		{
			Key: "impact", Label: "Impact", Kind: grid.Enum, Choices: impacts,
			Text: func(f *store.Finding) string { return f.Impact },
		},
		{
			Key: colTracking, Label: "Suivi", Kind: grid.Enum, Choices: statuses,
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

// findingPresets : chaque preset est un jeu de règles. Sans règle de pertinence, la liste ne
// montre que ce qui vous concerne : cette règle est alors implicite (findingRules), et se voit.
var findingPresets = func() (out [presetCount]grid.Preset) {
	is := func(field, value string) grid.Rule { return grid.Rule{Field: field, Op: grid.Is, Value: value} }
	mine := is(colRelevance, relevance.Relevant)
	with := func(label string, rules ...grid.Rule) grid.Preset {
		p := grid.Rules(label, 0, rules...)
		p.Match = append([]grid.Rule{mine}, p.Match...)
		return p
	}
	out[presetMine] = with("Me concernent")
	out[presetUrgent] = with("Urgentes", is(colPriority, store.PriorityUrgent))
	out[presetExploited] = with("Exploitées", is(colExploited, yes))
	out[presetNew] = with("Nouvelles", grid.Rule{Field: colAge, Op: grid.Max, Value: strconv.Itoa(focusDays)})
	out[presetFix] = with("Avec correctif", is(colFix, yes))
	out[presetWaiting] = with("Sans correctif", is(colFix, no))
	out[presetDismissed] = with("Écartées", is(colDismissed, yes))
	out[presetNoise] = grid.Rules("Bruit", 0, is(colRelevance, relevance.Unlikely), is(colRelevance, relevance.Unused))
	out[presetAll] = grid.Preset{Label: labelAll, Set: url.Values{paramRelevance: {periodAll}}}
	return out
}()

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
	{Key: colSeverity, Label: labelSeverity, Field: colSeverity},
	{Key: "priorite", Label: "Priorité", Field: colPriority},
	{Key: "correctif", Label: "Correctif", Field: colFix},
	{Key: "vue", Label: "Vue", Field: colAge},
}

// findingParams : les paramètres que la liste des constats recopie dans ses liens.
var findingParams = []string{"q", paramRelevance, "fold", grid.ParamFilter, grid.ParamSort}

// failleParams : la page Failles garde en plus la cible d'une adresse ancienne.
var failleParams = append(slices.Clone(findingParams), paramTarget)

// findingLegacy : les anciens paramètres (liens des alertes, favoris d'avant), dits en règles.
var findingLegacy = legacy{
	paramSeverity: func(v string) []grid.Rule {
		if osv.SeverityRank(strings.ToUpper(v)) >= len(osv.Severities) {
			return nil
		}
		return []grid.Rule{{Field: colSeverity, Op: grid.Is, Value: strings.ToLower(v)}}
	},
	// « à partir de ce niveau » : le niveau et ceux au-dessus
	"priority": func(v string) []grid.Rule {
		var out []grid.Rule
		for _, level := range []string{store.PriorityUrgent, store.PriorityHigh, store.PriorityMedium} {
			out = append(out, grid.Rule{Field: colPriority, Op: grid.Is, Value: level})
			if level == v {
				return out
			}
		}
		return nil
	},
	paramKEV: flagRule(colExploited, yes),
	paramDays: func(v string) []grid.Rule {
		if d, err := strconv.Atoi(v); err != nil || d <= 0 || d > 365 {
			return nil
		}
		return []grid.Rule{{Field: colAge, Op: grid.Max, Value: v}}
	},
	paramFixable: func(v string) []grid.Rule {
		switch v {
		case "1":
			return []grid.Rule{{Field: colFix, Op: grid.Is, Value: yes}}
		case "0":
			return []grid.Rule{{Field: colFix, Op: grid.Is, Value: no}}
		}
		return nil
	},
	"dismissed": flagRule(colDismissed, yes),
	// « all » reste un paramètre : c'est lui qui retire la restriction implicite.
	paramRelevance: func(v string) []grid.Rule {
		var values []string
		switch v {
		case paramNoise:
			values = []string{relevance.Unlikely, relevance.Unused}
		case relevance.Unlikely, relevance.Unused, relevance.Relevant:
			values = []string{v}
		}
		out := make([]grid.Rule, 0, len(values))
		for _, value := range values {
			out = append(out, grid.Rule{Field: colRelevance, Op: grid.Is, Value: value})
		}
		return out
	},
}

func hasRule(rules []grid.Rule, field string) bool {
	return slices.ContainsFunc(rules, func(r grid.Rule) bool { return r.Field == field })
}

// findingRules : les règles actives d'une liste de constats, l'implicite comprise : sans règle
// de pertinence (ni relevance=all), seules les failles qui vous concernent sont listées.
func findingRules(schema grid.Schema[*store.Finding], q url.Values) []grid.Rule {
	rules := schema.Parse(q)
	if q.Get(paramRelevance) != periodAll && !hasRule(rules, colRelevance) {
		rules = append([]grid.Rule{{Field: colRelevance, Op: grid.Is, Value: relevance.Relevant}}, rules...)
	}
	return rules
}

// findingMatch : le filtre de la liste. Les failles que vous avez écartées restent de côté tant
// qu'aucune règle ne les demande (elles se comptent sous la liste).
func findingMatch(schema grid.Schema[*store.Finding], q url.Values) func(*store.Finding) bool {
	rules := findingRules(schema, q)
	asked := slices.ContainsFunc(rules, func(r grid.Rule) bool {
		return r.Field == colDismissed || r.Field == colTracking && r.Op == grid.Is &&
			(r.Value == store.StatusAccepted || r.Value == store.StatusFalsePositive || r.Value == store.StatusPostponed)
	})
	if !asked {
		rules = append(rules, grid.Rule{Field: colDismissed, Op: grid.Is, Value: no})
	}
	return schema.Matcher(rules)
}

// noiseOnly : les règles ne demandent que du bruit ; la liste le range alors par paquet, avec
// ses raisons.
func noiseOnly(rules []grid.Rule) bool {
	only := false
	for _, r := range rules {
		if r.Field != colRelevance {
			continue
		}
		if r.Op != grid.Is || r.Value == relevance.Relevant {
			return false
		}
		only = true
	}
	return only
}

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
	rules := findingRules(schema, q)
	presets := slices.Clone(findingPresets[:])
	for i := range presets {
		presets[i].Count = facets.counts[i]
	}
	chips := schema.Chips(st, rules)
	for i := range chips {
		if chips[i].Key != colRelevance {
			continue
		}
		// retirer la pertinence, c'est demander tout : l'implicite ne doit pas revenir
		rest := url.Values{paramRelevance: {periodAll}}
		for _, r := range rules {
			if r.Field != colRelevance {
				rest.Add(grid.ParamFilter, r.Param())
			}
		}
		chips[i].Remove = st.Href(rest, grid.ParamFilter, paramRelevance)
	}
	if f.TargetID != "" && path == pathFailles {
		chips = append(chips, grid.Chip{Field: labelTarget, Op: "est", Value: f.TargetID, Remove: st.Href(nil, paramTarget)})
	}
	bar := grid.Bar{
		Path:  path,
		Tabs:  st.Tabs(presets, rules, paramRelevance),
		Chips: chips,
		Menus: schema.Menus(st, rules),
		Query: f.Query,
		Keep:  st.Hidden("q"),
	}
	if f.Query != "" || st.Query.Has(grid.ParamFilter) || st.Query.Has(paramRelevance) || st.Query.Has(paramTarget) && path == pathFailles {
		bar.Clear = st.Href(nil, "q", grid.ParamFilter, paramRelevance, paramTarget)
	}
	v := gridView{Bar: bar, Heads: schema.Heads(st, schema.ParseSort(q), findingColumns)}
	v.severities(st, rules, sev)
	return v
}

// severityKey : la gravité telle qu'elle s'écrit dans une règle, sans allouer.
func severityKey(s string) string {
	switch s {
	case osv.Critical:
		return "critical"
	case osv.High:
		return "high"
	case osv.Medium:
		return "medium"
	case osv.Low:
		return "low"
	}
	return "unknown"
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
