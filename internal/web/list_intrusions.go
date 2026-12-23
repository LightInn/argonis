package web

// « Intrusions » en tableaux sur le moteur commun : les éléments (signaux, références à
// valider, éléments acceptés ou d'origine) et, dessous, les machines. La validation garde ses
// empreintes : on ne valide que ce qui est affiché et coché.

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/web/grid"
)

// Les natures d'une ligne.
const (
	natureSignal   = "signal"
	naturePending  = "valider"
	natureAccepted = "accepte"
	natureExpected = "origine"
	natureClosed   = "clos"
)

// Les champs du tableau, et le paramètre qui retire la restriction implicite.
const (
	labelNature  = "Nature"
	fieldElement = "element"
	fieldNature  = "nature"
	fieldState   = "etat"
	fieldSince   = "depuis"
	paramAll     = "tout"
)

// Les états d'une machine (champ « etat »).
const (
	stateSignals    = "signaux"
	statePending    = "a-valider"
	stateUnverified = "non-verifiee"
	stateClean      = "saine"
	stateWatched    = "surveillee"
)

var natureLabels = map[string]string{
	natureSignal: "Signal", naturePending: "À valider", natureAccepted: "Accepté",
	natureExpected: "D'origine", natureClosed: "Clos",
}

var intrusionParams = []string{"q", paramAll, grid.ParamFilter, grid.ParamSort}

// intrusionLegacy : les anciennes vues de la page, en règles.
var intrusionLegacy = legacy{
	paramView: func(v string) []grid.Rule {
		state := map[string]string{"signaux": stateSignals, "a-valider": statePending, "non-verifiees": stateUnverified, "saines": stateClean}[v]
		if state == "" {
			return nil
		}
		return []grid.Rule{{Field: fieldState, Op: grid.Is, Value: state}}
	},
	// « signaux clos compris » : ce qui est à traiter, et les clos
	"closed": func(v string) []grid.Rule {
		if v != "1" {
			return nil
		}
		var out []grid.Rule
		for _, n := range []string{natureSignal, naturePending, natureClosed} {
			out = append(out, grid.Rule{Field: fieldNature, Op: grid.Is, Value: n})
		}
		return out
	},
}

// intrusionLine : une ligne du tableau des éléments. Un seul des détails est rempli.
type intrusionLine struct {
	Nature, NatureLabel string
	Node                string // la machine ; plusieurs, séparées par des virgules, pour le parc
	Severity            string
	Title, Detail       string
	Since               time.Time
	State               string // l'état de sa machine

	// Pick : « empreinte:lot » d'un élément à cocher, envoyé par le formulaire Form.
	Pick, Form string
	Checked    bool
	Own        bool // propre à une machine, dans la relecture du parc
	// Unverified : ligne propre à une machine dont le dernier passage n'a pas tout lu.
	Unverified bool

	Signal   *intrusionSignalView
	Accepted *intrusionSignalView
	Lot      *store.PendingLot
	Single   *singleRow
	Review   *reviewRow
	Expected *store.BaselineEntry
}

// validationBar : le bouton de validation des lignes cochées d'une machine.
type validationBar struct {
	intrusionMachine

	Form string
}

func (m *intrusionMachine) pending() bool { return m.Baseline && !m.Validated && !m.Monitored }

func (m *intrusionMachine) state() string {
	switch {
	case m.Active > 0:
		return stateSignals
	// Un contrôle qui a échoué passe avant une référence à valider : on ne doit pas le taire.
	case m.Unverified:
		return stateUnverified
	case m.pending():
		return statePending
	case m.Clean:
		return stateClean
	}
	return stateWatched
}

func severityRank(s string) float64 {
	return float64(slices.Index([]string{"basse", "moyenne", "haute", "critique"}, s) + 1)
}

func intrusionSchema(now time.Time) grid.Schema[*intrusionLine] {
	natures := make([]grid.Choice, 0, len(natureLabels))
	for _, n := range []string{natureSignal, naturePending, natureAccepted, natureExpected, natureClosed} {
		natures = append(natures, grid.Choice{Value: n, Label: natureLabels[n]})
	}
	return grid.Schema[*intrusionLine]{
		{
			Key: fieldNature, Label: labelNature, Kind: grid.Enum, Choices: natures,
			Text: func(l *intrusionLine) string { return l.Nature },
		},
		{
			Key: colSeverity, Label: labelSeverity, Kind: grid.Enum,
			Choices: fixedChoices("critique", "Critique", "haute", "Haute", "moyenne", "Moyenne", "basse", "Basse"),
			Text:    func(l *intrusionLine) string { return l.Severity },
			Num:     func(l *intrusionLine) float64 { return severityRank(l.Severity) },
		},
		{
			Key: fieldState, Label: "État de la machine", Kind: grid.Enum,
			Choices: fixedChoices(stateSignals, "Avec des signaux", statePending, "Référence à valider", stateUnverified, "Non vérifiée", stateClean, "Saine", stateWatched, "Surveillée"),
			Text:    func(l *intrusionLine) string { return l.State },
		},
		{Key: fieldMachine, Label: labelMachine, Kind: grid.Text, Text: func(l *intrusionLine) string { return l.Node }},
		{Key: fieldElement, Label: "Élément", Kind: grid.Text, Text: func(l *intrusionLine) string { return l.Title + " " + l.Detail }},
		{Key: fieldSince, Label: "Depuis (jours)", Kind: grid.Number, Num: func(l *intrusionLine) float64 {
			if l.Since.IsZero() {
				return 0
			}
			return now.Sub(l.Since).Hours() / 24
		}},
	}
}

var intrusionColumns = []grid.Column{
	{Key: fieldElement, Label: "Élément", Field: fieldElement},
	{Key: fieldMachine, Label: labelMachine, Field: fieldMachine},
	{Key: fieldNature, Label: labelNature, Field: fieldNature},
	{Key: colSeverity, Label: labelSeverity, Field: colSeverity},
	{Key: fieldSince, Label: "Depuis", Field: fieldSince},
}

// lineSet : les lignes par nature, avant de les mettre bout à bout.
type lineSet struct{ signals, pending, accepted, expected, closed []*intrusionLine }

func (s *lineSet) addSignals(m *intrusionMachine) {
	for j := range m.Signals {
		g := &m.Signals[j]
		l := &intrusionLine{Nature: natureSignal, Node: m.Node, Severity: g.Severity, Title: g.Title, Detail: g.Detail, Since: g.FirstSeen, Signal: g}
		if g.Closed {
			l.Nature = natureClosed
			s.closed = append(s.closed, l)
			continue
		}
		s.signals = append(s.signals, l)
	}
	for j := range m.Accepted {
		g := &m.Accepted[j]
		s.accepted = append(s.accepted, &intrusionLine{Nature: natureAccepted, Node: m.Node, Title: g.Title, Detail: g.Detail, Since: g.AcceptedAt, Accepted: g})
	}
}

// addBaseline : ce qui attend sur une machine. Relue avec le parc, seuls ses éléments
// d'origine restent à son nom.
func (s *lineSet) addBaseline(m *intrusionMachine) {
	if m.InFleet {
		for j := range m.Expected {
			e := &m.Expected[j]
			s.expected = append(s.expected, &intrusionLine{Nature: natureExpected, Node: m.Node, Title: e.Title, Detail: e.Reason, Expected: e})
		}
		return
	}
	if m.Validated || !m.Baseline {
		return
	}
	form := "valider-" + anchor(m.Node)
	for j := range m.Lots {
		l := &m.Lots[j]
		s.pending = append(s.pending, &intrusionLine{Nature: naturePending, Node: m.Node, Title: l.Title, Detail: l.Contains, Lot: l, Pick: l.Digest + ":" + l.ID, Form: form, Checked: true})
	}
	for j := range m.Singles {
		l := &m.Singles[j]
		s.pending = append(s.pending, &intrusionLine{Nature: naturePending, Node: m.Node, Title: l.Title, Detail: l.Contains, Single: l, Pick: l.Digest + ":" + l.ID, Form: form})
	}
}

// fleetLines : la relecture du parc, ce qui est commun d'abord.
func (f *fleetReview) lines() []*intrusionLine {
	if f == nil {
		return nil
	}
	out := make([]*intrusionLine, 0, f.Lines)
	for i := range f.Shared {
		r := &f.Shared[i]
		out = append(out, &intrusionLine{Nature: naturePending, Node: r.Nodes, Title: r.Title, Detail: r.Reason, Review: r})
	}
	for _, o := range f.Own {
		for i := range o.Rows {
			r := &o.Rows[i]
			out = append(out, &intrusionLine{Nature: naturePending, Node: o.Node, Title: r.Title, Detail: r.Reason, Review: r, Own: true, Unverified: o.Unverified})
		}
	}
	return out
}

// lines : toutes les lignes, dans l'ordre où elles se traitent : les signaux (les plus graves
// d'abord), les références à valider, puis ce qui est attendu et ce qui est clos.
func (d *intrusionData) lines() []*intrusionLine {
	var set lineSet
	states := make(map[string]string, len(d.Machines))
	for i := range d.Machines {
		m := &d.Machines[i]
		states[m.Node] = m.state()
		set.addSignals(m)
		set.addBaseline(m)
	}
	slices.SortStableFunc(set.signals, func(a, b *intrusionLine) int { return int(severityRank(b.Severity) - severityRank(a.Severity)) })
	out := slices.Concat(set.signals, d.Fleet.lines(), set.pending, set.accepted, set.expected, set.closed)
	for _, l := range out {
		l.NatureLabel = natureLabels[l.Nature]
		first, _, _ := strings.Cut(l.Node, ", ")
		l.State = states[first]
	}
	return out
}

// intrusionRules : les règles actives. Sans règle de nature (ni tout=1), la page montre ce
// qui est à traiter : les signaux et les références à valider.
func intrusionRules(schema grid.Schema[*intrusionLine], q url.Values) []grid.Rule {
	rules := schema.Parse(q)
	if q.Get(paramAll) != "1" && !hasRule(rules, fieldNature) {
		rules = append([]grid.Rule{{Field: fieldNature, Op: grid.Is, Value: natureSignal}, {Field: fieldNature, Op: grid.Is, Value: naturePending}}, rules...)
	}
	return rules
}

func natureRule(n string) grid.Rule {
	return grid.Rule{Field: fieldNature, Op: grid.Is, Value: n}
}

// intrusionPresets : les vues, avec leur compte ; celles sans rien à montrer ne prennent pas
// de place.
func intrusionPresets(schema grid.Schema[*intrusionLine], all []*intrusionLine) []grid.Preset {
	view := func(label string, natures ...string) grid.Preset {
		rules := make([]grid.Rule, len(natures))
		for i, n := range natures {
			rules[i] = natureRule(n)
		}
		match, n := schema.Matcher(rules), 0
		for _, l := range all {
			if match(l) {
				n++
			}
		}
		return grid.Rules(label, n, rules...)
	}
	todo := view("À traiter", natureSignal, naturePending)
	todo.Set = nil // les règles implicites : l'adresse nue
	out := []grid.Preset{todo, view("Signaux", natureSignal), view("À valider", naturePending)}
	for _, p := range []grid.Preset{view("Acceptés", natureAccepted), view("D'origine", natureExpected), view("Clos", natureClosed)} {
		if p.Count > 0 {
			out = append(out, p)
		}
	}
	return append(out, grid.Preset{Label: labelAll, Set: url.Values{paramAll: {"1"}}, Count: len(all)})
}

// intrusionChips : les puces ; retirer celle de la nature, c'est demander tout.
func intrusionChips(schema grid.Schema[*intrusionLine], st grid.State, rules []grid.Rule) []grid.Chip {
	chips := schema.Chips(st, rules)
	for i := range chips {
		if chips[i].Key != fieldNature {
			continue
		}
		rest := url.Values{paramAll: {"1"}}
		for _, r := range rules {
			if r.Field != fieldNature {
				rest.Add(grid.ParamFilter, r.Param())
			}
		}
		chips[i].Remove = st.Href(rest, grid.ParamFilter, paramAll)
	}
	return chips
}

// searched : les lignes dont le titre, le détail ou la machine contiennent query.
func searched(lines []*intrusionLine, query string) []*intrusionLine {
	if query == "" {
		return lines
	}
	return slices.DeleteFunc(slices.Clone(lines), func(l *intrusionLine) bool {
		return !strings.Contains(strings.ToLower(l.Title+" "+l.Detail+" "+l.Node), query)
	})
}

// table prépare la barre, les lignes affichées et les boutons de validation.
func (d *intrusionData) table(ctx context.Context, q url.Values, now time.Time) {
	const path = "/intrusions"
	all := d.lines()
	schema := intrusionSchema(now)
	rules := intrusionRules(schema, q)
	query := strings.ToLower(strings.TrimSpace(q.Get("q")))
	st := grid.State{Path: path, Query: listQuery(ctx, q, intrusionParams)}

	bar := grid.Bar{
		Path: path, Tabs: st.Tabs(intrusionPresets(schema, all), rules, paramAll), Chips: intrusionChips(schema, st, rules),
		Menus: schema.Menus(st, rules), Query: q.Get("q"), Keep: st.Hidden("q"),
	}
	if query != "" || st.Query.Has(grid.ParamFilter) || st.Query.Has(paramAll) {
		bar.Clear = st.Href(nil, "q", grid.ParamFilter, paramAll)
	}
	order := schema.ParseSort(q)
	d.List = gridView{Bar: bar, Heads: schema.Heads(st, order, intrusionColumns)}
	d.Lines = schema.Apply(searched(all, query), rules, order)
	d.validation(rules, query)
}

// validation : un bouton par machine dont des lignes à cocher sont affichées. Le bouton du
// parc valide tout ce qui attend sur ses machines : il ne s'offre que sur une liste qui les
// montre toutes, sans recherche ni filtre.
func (d *intrusionData) validation(rules []grid.Rule, query string) {
	shown := map[string]bool{}
	for _, l := range d.Lines {
		if l.Pick != "" {
			shown[l.Node] = true
		}
	}
	for i := range d.Machines {
		m := &d.Machines[i]
		if shown[m.Node] && !m.InFleet {
			d.Bars = append(d.Bars, validationBar{*m, "valider-" + anchor(m.Node)})
		}
	}
	d.FleetShown = slices.ContainsFunc(d.Lines, func(l *intrusionLine) bool { return l.Review != nil })
	d.FleetWhole = d.FleetShown && query == "" && !slices.ContainsFunc(rules, func(r grid.Rule) bool { return r.Field != fieldNature })
}
