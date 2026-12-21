package template

import (
	"strings"
	"testing"
)

type counts struct{ a, b int } //nolint:recvcheck // récepteurs mêlés exprès : les deux cas d'appel

func (c *counts) Total() int                        { return c.a + c.b }
func (c counts) Plus(n int) int                     { return c.a + n }
func (counts) Join(sep string, xs ...string) string { return strings.Join(xs, sep) }
func (*counts) Hidden() int                         { return 0 }

type page struct {
	C   counts
	P   *counts
	Nil *counts
	Any any
}

// Une méthode inscrite s'appelle comme avec MethodByName (pointeur ou valeur, arguments,
// variadique, valeur dans une interface) ; une méthode non inscrite est introuvable.
func TestMethods(t *testing.T) {
	Methods((*counts).Total, counts.Plus, counts.Join)
	run := func(src string, data any) (string, error) {
		var b strings.Builder
		err := Must(New("").Parse(src)).Execute(&b, data)
		return b.String(), err
	}
	p := &page{C: counts{1, 2}, P: &counts{3, 4}, Any: counts{5, 6}}
	for src, want := range map[string]string{
		`{{.P.Total}}`:                  "7",
		`{{.C.Total}}`:                  "3", // champ adressable d'un pointeur : méthodes de *T
		`{{.P.Plus 10}}`:                "13",
		`{{.C.Plus 10}}`:                "11",
		`{{.Any.Plus 1}}`:               "6",
		`{{.C.Join "," "x" "y"}}`:       "x,y",
		`{{.P.Join "-"}}`:               "",
		`{{with .C}}{{.Plus 2}}{{end}}`: "3",
	} {
		got, err := run(src, p)
		if err != nil || got != want {
			t.Errorf("%s : %q %v, attendu %q", src, got, err, want)
		}
	}
	// Valeur non adressable : seulement les méthodes de T.
	if _, err := run(`{{.Total}}`, counts{1, 2}); err == nil {
		t.Error("méthode de *T sur une valeur : erreur attendue")
	}
	if got, err := run(`{{.Plus 1}}`, counts{1, 2}); err != nil || got != "2" {
		t.Errorf("méthode de T sur une valeur : %q %v", got, err)
	}
	for _, src := range []string{`{{.P.Hidden}}`, `{{.Nil.Plus 1}}`} {
		if _, err := run(src, p); err == nil {
			t.Errorf("%s : erreur attendue", src)
		}
	}
}
