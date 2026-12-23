package grid

import (
	"net/url"
	"slices"
	"strings"
)

// Ce que les gabarits lisent : presets, puces, menus « + Filtre » et en-têtes triables. Tout est
// en champs : aucune méthode n'est appelée depuis un gabarit.

// State : la liste affichée, son adresse et ses paramètres.
type State struct {
	Path  string
	Query url.Values
}

// transient : ce qui ne survit pas à un changement de vue (pagination, formulaire « + Filtre »).
var transient = []string{"offset", "rows", paramAdd, paramOp, paramValue}

// Href : l'adresse de la liste après retrait de drop puis ajout de set.
func (st State) Href(set url.Values, drop ...string) string {
	v := url.Values{}
	for k, vs := range st.Query {
		if !slices.Contains(drop, k) && !slices.Contains(transient, k) {
			addValues(v, k, vs)
		}
	}
	for k, vs := range set {
		addValues(v, k, vs)
	}
	if len(v) == 0 {
		return st.Path
	}
	return st.Path + "?" + v.Encode()
}

// addValues ajoute les valeurs non vides.
func addValues(v url.Values, k string, values []string) {
	for _, x := range values {
		if x != "" {
			v.Add(k, x)
		}
	}
}

// Canonical : l'adresse de la vue telle que le moteur l'a comprise (règles écrites en f).
func (st State) Canonical(rules []Rule) string {
	set := url.Values{}
	for _, r := range rules {
		set.Add(ParamFilter, r.Param())
	}
	return st.Href(set, ParamFilter)
}

// Preset : une vue toute faite, c'est-à-dire un jeu de règles. Set donne les paramètres qu'elle
// écrit dans l'adresse (ses règles, en f) ; Match, les règles que la liste montre alors en
// puces, les implicites comprises ; Count, son nombre de lignes (-1 : non compté).
type Preset struct {
	Label string
	Set   url.Values
	Match []Rule
	Count int
}

// Rules : un preset fait des règles données, qu'il écrit dans l'adresse et montre.
func Rules(label string, count int, rules ...Rule) Preset {
	p := Preset{Label: label, Count: count, Match: rules, Set: url.Values{}}
	for _, r := range rules {
		p.Set.Add(ParamFilter, r.Param())
	}
	return p
}

// Tab : un preset prêt à afficher.
type Tab struct {
	Label, Href string
	Count       int
	Counted, On bool
}

// fits dit si le preset est en place : toutes ses règles sont parmi les règles actives, et ses
// paramètres autres que f sont dans l'adresse. score départage : le plus précis l'emporte.
func (st State) fits(p Preset, active []Rule) (score int, ok bool) {
	for _, r := range p.Match {
		if !slices.Contains(active, r) {
			return 0, false
		}
	}
	score = len(p.Match)
	for k := range p.Set {
		if k == ParamFilter {
			continue
		}
		if st.Query.Get(k) != p.Set.Get(k) {
			return 0, false
		}
		score++
	}
	return score, true
}

// Tabs : les presets, d'après les règles actives. L'onglet allumé est le plus précis de ceux
// qui sont en place : ajouter un filtre ou une recherche le laisse allumé. Choisir un preset
// remplace les filtres et garde la recherche et le tri ; drop : d'autres paramètres à quitter.
func (st State) Tabs(presets []Preset, active []Rule, drop ...string) []Tab {
	drop = append(slices.Clone(drop), ParamFilter)
	for _, p := range presets {
		for k := range p.Set {
			if !slices.Contains(drop, k) {
				drop = append(drop, k)
			}
		}
	}
	out := make([]Tab, len(presets))
	lit, best := -1, -1
	for i, p := range presets {
		if score, ok := st.fits(p, active); ok && score > best {
			lit, best = i, score
		}
		out[i] = Tab{Label: p.Label, Href: st.Href(p.Set, drop...), Count: p.Count, Counted: p.Count >= 0}
	}
	if lit >= 0 {
		out[lit].On = true
	}
	return out
}

// Chip : un filtre actif, avec le lien qui le retire. Key : le champ de la règle.
type Chip struct {
	Key, Field, Op, Value, Remove string
	// Edit : l'éditeur du champ, ouvert d'un clic sur la valeur (nil : la valeur ne se change pas).
	Edit *Menu
}

// opLabels : les opérateurs tels qu'on les lit.
var opLabels = map[string]string{Is: "est", Not: "n'est pas", Has: "contient", Min: "au moins", Max: "au plus"}

// Chips : les règles actives, une puce par champ et opérateur.
func (s Schema[T]) Chips(st State, rules []Rule) []Chip {
	var out []Chip
	var seen [][2]string
	for _, r := range rules {
		k := [2]string{r.Field, r.Op}
		if slices.Contains(seen, k) {
			continue
		}
		seen = append(seen, k)
		f, _ := s.Field(r.Field)
		label := opLabels[r.Op]
		if f.Kind == Text && r.Op == Not {
			label = "ne contient pas"
		}
		var values []string
		rest := url.Values{}
		for _, o := range rules {
			if o.Field == r.Field && o.Op == r.Op {
				values = append(values, f.choiceLabel(o.Value))
			} else {
				rest.Add(ParamFilter, o.Param())
			}
		}
		edit := f.menu(st.Path, st.Hidden(ParamFilter), rules, r.Op)
		out = append(out, Chip{Key: f.Key, Field: f.Label, Op: label, Value: strings.Join(values, ", "), Remove: st.Href(rest, ParamFilter), Edit: &edit})
	}
	return out
}

func (f Field[T]) choiceLabel(value string) string {
	i := slices.IndexFunc(f.Choices, func(c Choice) bool { return c.Value == value })
	if i < 0 {
		return value
	}
	return f.Choices[i].Label
}

// Hidden : un champ caché de formulaire.
type Hidden struct{ Name, Value string }

// Hidden : les paramètres à conserver quand un formulaire redemande la liste, hors drop.
func (st State) Hidden(drop ...string) []Hidden {
	var out []Hidden
	for k, vs := range st.Query {
		if slices.Contains(drop, k) || slices.Contains(transient, k) {
			continue
		}
		for _, v := range vs {
			if v != "" {
				out = append(out, Hidden{k, v})
			}
		}
	}
	slices.SortFunc(out, func(a, b Hidden) int { return strings.Compare(a.Name+a.Value, b.Name+b.Value) })
	return out
}

// MenuChoice : une valeur à cocher.
type MenuChoice struct {
	Value, Label string
	On           bool
}

// Menu : le menu « + Filtre » d'un champ.
type Menu struct {
	Key, Label      string
	Choices         []MenuChoice // Enum
	Text, Number    bool
	Value           string   // Text et Number : la valeur en place
	Negated, Atmost bool     // Enum : « n'est pas » ; Number : « au plus »
	Keep            []Hidden // les autres paramètres et les règles des autres champs
	Active          bool
	Path            string
	// Bool : deux choix qui s'excluent, un clic suffit. Long : assez de choix pour y chercher.
	Bool, Long bool
}

// Au-delà, les choix d'un menu se cherchent.
const longChoices = 8

// Menus : un menu par champ filtrable. Un Enum sans valeur proposée n'en a pas.
func (s Schema[T]) Menus(st State, rules []Rule) []Menu {
	keep := st.Hidden(ParamFilter)
	var out []Menu
	for _, f := range s {
		if f.Kind != Enum || len(f.Choices) > 0 {
			out = append(out, f.menu(st.Path, keep, rules, ""))
		}
	}
	return out
}

// menu : l'éditeur d'un champ. editing est l'opérateur de la puce qu'on change ("" : on ajoute).
func (f Field[T]) menu(path string, keep []Hidden, rules []Rule, editing string) Menu {
	m := Menu{Key: f.Key, Label: f.Label, Text: f.Kind == Text, Number: f.Kind == Number, Keep: slices.Clone(keep), Path: path, Long: len(f.Choices) > longChoices}
	m.Bool = len(f.Choices) == 2 && f.Choices[0].Value == "oui" && f.Choices[1].Value == "non"
	var mine []string
	for _, r := range rules {
		other := r.Field != f.Key
		// Parse remplace tout un champ à choix, mais le seul opérateur d'un texte ou d'un nombre :
		// les autres voyagent avec le formulaire.
		if other || (f.Kind != Enum && r.Op != editing) {
			m.Keep = append(m.Keep, Hidden{ParamFilter, r.Param()})
		}
		if other || (editing != "" && r.Op != editing) {
			continue
		}
		mine = append(mine, r.Value)
		m.Active = true
		m.Negated = r.Op == Not
		m.Atmost = r.Op == Max
		m.Value = r.Value
	}
	for _, c := range f.Choices {
		m.Choices = append(m.Choices, MenuChoice{c.Value, c.Label, slices.Contains(mine, c.Value)})
	}
	return m
}

// Head : l'en-tête d'une colonne.
type Head struct {
	Key, Label, Class string
	Href              string // "" : la colonne ne se trie pas
	Dir               int    // 1 croissant, -1 décroissant, 0 pas de tri sur cette colonne
}

// Column : une colonne d'un tableau, et le champ qui la trie ("" : aucun).
type Column struct{ Key, Label, Field string }

// Heads : les en-têtes. Un premier clic trie dans le sens utile (les mesures de la plus
// grande à la plus petite, le texte de A à Z), le suivant l'inverse, le troisième revient à
// l'ordre de la liste.
func (s Schema[T]) Heads(st State, order Sort, cols []Column) []Head {
	out := make([]Head, len(cols))
	for i, c := range cols {
		h := Head{Key: c.Key, Label: c.Label, Class: "c-" + c.Key}
		f, ok := s.Field(c.Field)
		if !ok {
			out[i] = h
			continue
		}
		// les mesures commencent par la plus grande
		first := c.Field
		if f.Kind == Number || f.Num != nil && f.Kind == Enum {
			first = "-" + c.Field
		}
		var next string
		h.Dir, next = cycle(c.Field, first, order)
		h.Href = st.Href(url.Values{ParamSort: {next}}, ParamSort)
		out[i] = h
	}
	return out
}

// cycle : le sens du tri en place sur la colonne (1, -1 ou 0) et ce que demande le clic
// suivant : first, puis l'inverse, puis plus de tri.
func cycle(field, first string, order Sort) (dir int, next string) {
	if order.Key != field {
		return 0, first
	}
	current, reverse := field, "-"+field
	dir = 1
	if order.Desc {
		current, reverse, dir = "-"+field, field, -1
	}
	if current != first {
		return dir, ""
	}
	return dir, reverse
}

// Bar : tout ce qu'un gabarit lit pour la barre d'une liste.
type Bar struct {
	Path  string
	Tabs  []Tab
	Chips []Chip
	Menus []Menu
	Query string   // la recherche libre
	Keep  []Hidden // à conserver quand la recherche redemande la liste
	Clear string   // "" : aucun filtre à effacer
}
