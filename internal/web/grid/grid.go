// Package grid : le moteur commun des listes du dashboard. Une liste décrit ses champs (Schema) ;
// les filtres, le tri et les presets se lisent dans l'adresse, si bien qu'une vue se partage, se
// met en favori et marche sans JavaScript. Le moteur ne rend rien : les gabarits lisent les
// puces, les menus et les en-têtes qu'il prépare.
package grid

import (
	"cmp"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Kind : ce que contient un champ, et donc comment on le filtre et le trie.
type Kind uint8

// Les genres de champs.
const (
	Enum   Kind = iota // une valeur parmi quelques-unes
	Text               // du texte libre
	Number             // une mesure
)

// Les opérateurs d'une règle.
const (
	Is  = "est"      // Enum : l'une des valeurs
	Not = "sauf"     // Enum : aucune des valeurs
	Has = "contient" // Text : au moins un des textes
	Min = "min"      // Number : au moins
	Max = "max"      // Number : au plus
)

// Les paramètres d'adresse du moteur.
const (
	ParamFilter = "f"   // une règle : champ:opérateur:valeur, répétable
	ParamSort   = "tri" // champ, précédé de "-" pour l'ordre décroissant
	paramAdd    = "ajout"
	paramOp     = "op"
	paramValue  = "v"
)

// Bornes d'une adresse : au-delà, les règles sont ignorées.
const (
	maxRules = 40
	maxValue = 200
)

// Choice : une valeur proposée pour un champ Enum.
type Choice struct{ Value, Label string }

// Field : un champ d'une liste.
type Field[T any] struct {
	Key, Label string
	Kind       Kind
	Text       func(T) string  // Enum et Text ; sert aussi au tri
	Num        func(T) float64 // Number ; pour un Enum ou un Text, le rang de tri s'il est donné
	Choices    []Choice        // Enum : les valeurs proposées
}

// Schema : les champs d'une liste.
type Schema[T any] []Field[T]

// Rule : une condition. Les règles d'un même champ et d'un même opérateur s'additionnent
// (« gravité est critique ou haute ») ; les champs différents se cumulent.
type Rule struct{ Field, Op, Value string }

// Param : la règle telle qu'elle s'écrit dans l'adresse.
func (r Rule) Param() string { return r.Field + ":" + r.Op + ":" + r.Value }

// Field renvoie le champ d'une clé.
func (s Schema[T]) Field(key string) (Field[T], bool) {
	i := slices.IndexFunc(s, func(f Field[T]) bool { return f.Key == key })
	if i < 0 {
		return Field[T]{}, false
	}
	return s[i], true
}

// allows dit si l'opérateur vaut pour le genre du champ.
func allows(k Kind, op string) bool {
	switch k {
	case Enum:
		return op == Is || op == Not
	case Text:
		return op == Has || op == Not
	case Number:
		return op == Min || op == Max
	}
	return false
}

// Parse lit les règles de l'adresse : les paramètres f, puis le formulaire « + Filtre »
// (ajout, op, v), qui remplace les règles de ce champ. Une règle inconnue ou vide est ignorée.
func (s Schema[T]) Parse(q url.Values) []Rule {
	var out []Rule
	add := func(r Rule) {
		r.Value = strings.TrimSpace(r.Value)
		f, ok := s.Field(r.Field)
		if !ok || !allows(f.Kind, r.Op) || r.Value == "" || len(r.Value) > maxValue || len(out) >= maxRules || slices.Contains(out, r) {
			return
		}
		if f.Kind == Number {
			if _, err := strconv.ParseFloat(number(r.Value), 64); err != nil {
				return
			}
		}
		out = append(out, r)
	}
	added, sense := q.Get(paramAdd), q.Get(paramOp)
	edited, _ := s.Field(added)
	for _, p := range q[ParamFilter] {
		field, rest, _ := strings.Cut(p, ":")
		op, value, _ := strings.Cut(rest, ":")
		// Le formulaire remplace tout un champ à choix ; pour un texte ou un nombre, le seul
		// opérateur envoyé, ce qui laisse composer « au moins » et « au plus ».
		if field != added || len(q[paramValue]) == 0 || (edited.Kind != Enum && op != sense) {
			add(Rule{field, op, value})
		}
	}
	for _, v := range q[paramValue] {
		add(Rule{added, sense, v})
	}
	return out
}

// number accepte la virgule décimale.
func number(s string) string { return strings.Replace(s, ",", ".", 1) }

// clause : les règles d'un champ et d'un opérateur, prêtes à comparer.
type clause[T any] struct {
	field  Field[T]
	op     string
	values []string
	bound  float64
}

// Matcher compile les règles : la fonction rendue ne fait aucune allocation propre. nil quand
// il n'y a rien à filtrer.
func (s Schema[T]) Matcher(rules []Rule) func(T) bool {
	var cs []clause[T]
	for _, r := range rules {
		f, ok := s.Field(r.Field)
		if !ok {
			continue
		}
		i := slices.IndexFunc(cs, func(c clause[T]) bool { return c.field.Key == r.Field && c.op == r.Op })
		if i < 0 {
			i = len(cs)
			cs = append(cs, clause[T]{field: f, op: r.Op})
		}
		cs[i].add(r.Value)
	}
	if len(cs) == 0 {
		return nil
	}
	return func(row T) bool {
		for i := range cs {
			if !cs[i].match(row) {
				return false
			}
		}
		return true
	}
}

// add ajoute une valeur à la clause, préparée pour la comparaison.
func (c *clause[T]) add(v string) {
	switch {
	case c.op == Has || (c.op == Not && c.field.Kind == Text):
		v = strings.ToLower(v) // comparé sans la casse
	case c.op == Min || c.op == Max:
		c.bound, _ = strconv.ParseFloat(number(v), 64)
	}
	c.values = append(c.values, v)
}

// contains : le texte de la ligne contient l'une des valeurs (déjà en minuscules).
func (c *clause[T]) contains(row T) bool {
	s := strings.ToLower(c.field.Text(row))
	return slices.ContainsFunc(c.values, func(v string) bool { return strings.Contains(s, v) })
}

func (c *clause[T]) match(row T) bool {
	switch c.op {
	case Is:
		return slices.Contains(c.values, c.field.Text(row))
	case Not:
		if c.field.Kind == Text {
			return !c.contains(row)
		}
		return !slices.Contains(c.values, c.field.Text(row))
	case Has:
		return c.contains(row)
	case Min:
		return c.field.Num(row) >= c.bound
	case Max:
		return c.field.Num(row) <= c.bound
	}
	return true
}

// Sort : le tri demandé par l'adresse.
type Sort struct {
	Key  string // "" : l'ordre propre à la liste
	Desc bool
}

// ParseSort lit le tri ; un champ inconnu est ignoré.
func (s Schema[T]) ParseSort(q url.Values) Sort {
	key, desc := strings.CutPrefix(q.Get(ParamSort), "-")
	if _, ok := s.Field(key); !ok {
		return Sort{}
	}
	return Sort{key, desc}
}

// SortKey : la valeur d'une ligne pour un tri, un nombre ou un texte. Une liste qui trie
// sans garder ses lignes (les constats) la relève ligne par ligne, puis compare avec Compare.
type SortKey struct {
	Num  float64
	Text string
}

// Value relève la valeur de tri d'une ligne.
func (f Field[T]) Value(row T) SortKey {
	if f.Num != nil {
		return SortKey{Num: f.Num(row)}
	}
	return SortKey{Text: f.Text(row)}
}

// Compare ordonne deux valeurs de tri.
func (s Sort) Compare(a, b SortKey) int {
	c := cmp.Or(cmp.Compare(a.Num, b.Num), strings.Compare(a.Text, b.Text))
	if s.Desc {
		return -c
	}
	return c
}

// Apply filtre et trie des lignes déjà en mémoire ; l'ordre d'origine départage les égalités.
func (s Schema[T]) Apply(rows []T, rules []Rule, order Sort) []T {
	match := s.Matcher(rules)
	out := make([]T, 0, len(rows))
	for _, r := range rows {
		if match == nil || match(r) {
			out = append(out, r)
		}
	}
	if f, ok := s.Field(order.Key); ok {
		slices.SortStableFunc(out, func(a, b T) int { return order.Compare(f.Value(a), f.Value(b)) })
	}
	return out
}
