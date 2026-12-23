package grid

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

type row struct {
	sev, pkg string
	score    float64
}

var schema = Schema[row]{
	{
		Key: "gravite", Label: "Gravité", Kind: Enum, Text: func(r row) string { return r.sev },
		Num:     func(r row) float64 { return float64(len(r.sev)) },
		Choices: []Choice{{"critique", "Critique"}, {"haute", "Haute"}, {"basse", "Basse"}},
	},
	{Key: "paquet", Label: "Paquet", Kind: Text, Text: func(r row) string { return r.pkg }},
	{Key: "score", Label: "Score", Kind: Number, Num: func(r row) float64 { return r.score }},
}

var rows = []row{{"critique", "OpenSSL", 9.8}, {"haute", "curl", 7.5}, {"basse", "libopenssl", 3}, {"haute", "zlib", 8}}

func names(rs []row) string {
	var out []string
	for _, r := range rs {
		out = append(out, r.pkg)
	}
	return strings.Join(out, ",")
}

func apply(t *testing.T, query string) string {
	t.Helper()
	q, err := url.ParseQuery(query)
	if err != nil {
		t.Fatal(err)
	}
	return names(schema.Apply(rows, schema.Parse(q), schema.ParseSort(q)))
}

func TestApply(t *testing.T) {
	for query, want := range map[string]string{
		"": "OpenSSL,curl,libopenssl,zlib",
		"f=gravite:est:critique&f=gravite:est:haute": "OpenSSL,curl,zlib",
		"f=gravite:sauf:haute":                       "OpenSSL,libopenssl",
		"f=paquet:contient:openssl":                  "OpenSSL,libopenssl",
		"f=paquet:sauf:OPENSSL":                      "curl,zlib",
		// Ajouter l'autre borne, ou l'autre sens, compose au lieu de remplacer
		"f=score:min:7&ajout=score&op=max&v=8":             "curl,zlib",
		"f=paquet:contient:ssl&ajout=paquet&op=sauf&v=lib": "OpenSSL",
		"f=score:min:7,5&tri=-score":                       "OpenSSL,zlib,curl",
		"f=score:min:7&f=score:max:8":                      "curl,zlib",
		"tri=paquet":                                       "OpenSSL,curl,libopenssl,zlib",
		// Ce qui n'est pas compris est ignoré, jamais fatal
		"f=inconnu:est:x&f=score:min:abc&f=paquet:est:curl&f=gravite&tri=inconnu": "OpenSSL,curl,libopenssl,zlib",
		// Le formulaire « + Filtre » remplace les règles de son champ et garde les autres
		"f=gravite:est:basse&f=score:min:5&ajout=gravite&op=est&v=haute&v=critique": "OpenSSL,curl,zlib",
		// Envoyé vide, il les retire
		"f=gravite:est:basse&ajout=paquet&op=contient&v=": "libopenssl",
	} {
		if got := apply(t, query); got != want {
			t.Errorf("%s : %s, attendu %s", query, got, want)
		}
	}
}

func TestBoundedInput(t *testing.T) {
	q := url.Values{}
	for i := range 100 {
		q.Add(ParamFilter, "paquet:contient:"+strings.Repeat("a", i+1))
	}
	q.Add(ParamFilter, "paquet:contient:"+strings.Repeat("b", maxValue+1))
	if got := len(schema.Parse(q)); got != maxRules {
		t.Errorf("%d règles", got)
	}
}

func TestChipsAndTabs(t *testing.T) {
	q, _ := url.ParseQuery("kev=1&q=ssl&dossier=a&f=gravite:est:critique&f=gravite:est:haute&f=score:min:7&offset=50")
	st := State{"/failles", q}
	rules := schema.Parse(q)
	chips := schema.Chips(st, rules)
	if len(chips) != 2 || chips[0].Value != "Critique, Haute" || chips[1].Op != "au moins" {
		t.Fatalf("puces : %+v", chips)
	}
	if strings.Contains(chips[0].Remove, "gravite") || !strings.Contains(chips[0].Remove, "score") || strings.Contains(chips[0].Remove, "offset") {
		t.Errorf("retrait : %s", chips[0].Remove)
	}
	// Un preset est un jeu de règles : allumé si toutes sont en place, le plus précis l'emporte.
	grave := Rule{"gravite", Is, "critique"}
	presets := []Preset{
		{Label: "Tout", Count: -1},
		Rules("Critiques", 3, grave),
		Rules("Critiques et hautes", 4, grave, Rule{"gravite", Is, "haute"}),
		Rules("Basses", 0, Rule{"gravite", Is, "basse"}),
	}
	tabs := st.Tabs(presets, rules)
	if tabs[0].On || tabs[1].On || !tabs[2].On || tabs[0].Counted || !tabs[1].Counted {
		t.Fatalf("onglets : %+v", tabs)
	}
	// Changer de vue remplace les filtres et garde la recherche et le dossier.
	if tabs[0].Href != "/failles?dossier=a&kev=1&q=ssl" {
		t.Errorf("onglet : %s", tabs[0].Href)
	}
	if tabs[1].Href != "/failles?dossier=a&f=gravite%3Aest%3Acritique&kev=1&q=ssl" {
		t.Errorf("onglet : %s", tabs[1].Href)
	}
	if got := st.Canonical(rules[:1]); got != "/failles?dossier=a&f=gravite%3Aest%3Acritique&kev=1&q=ssl" {
		t.Errorf("adresse : %s", got)
	}
}

func TestHeadsCycle(t *testing.T) {
	cols := []Column{{"paquet", "Paquet", "paquet"}, {"score", "Score", "score"}, {"autre", "Autre", ""}}
	href := func(tri string, i int) (string, int) {
		q := url.Values{}
		if tri != "" {
			q.Set(ParamSort, tri)
		}
		h := schema.Heads(State{"/l", q}, schema.ParseSort(q), cols)[i]
		return h.Href, h.Dir
	}
	for _, c := range []struct {
		tri  string
		col  int
		want string
		dir  int
	}{
		{"", 0, "/l?tri=paquet", 0},
		{"paquet", 0, "/l?tri=-paquet", 1},
		{"-paquet", 0, "/l", -1},
		{"", 1, "/l?tri=-score", 0},
		{"-score", 1, "/l?tri=score", -1},
		{"score", 1, "/l", 1},
		{"", 2, "", 0},
	} {
		if got, dir := href(c.tri, c.col); got != c.want || dir != c.dir {
			t.Errorf("%q col %d : %s (%d), attendu %s (%d)", c.tri, c.col, got, dir, c.want, c.dir)
		}
	}
	menus := schema.Menus(State{"/l", url.Values{"kev": {"1"}}}, []Rule{{"gravite", Not, "haute"}, {"score", Max, "5"}})
	if len(menus) != 3 || !menus[0].Negated || !menus[0].Choices[1].On || !menus[2].Atmost {
		t.Fatalf("menus : %+v", menus)
	}
	if !slices.Contains(menus[0].Keep, Hidden{ParamFilter, "score:max:5"}) || !slices.Contains(menus[0].Keep, Hidden{"kev", "1"}) {
		t.Errorf("à conserver : %+v", menus[0].Keep)
	}
}

// Une puce porte l'éditeur de son champ, avec ce qui est déjà choisi et les autres règles.
func TestChipEditor(t *testing.T) {
	q, _ := url.ParseQuery("f=paquet:sauf:ssl&f=gravite:est:haute&q=x")
	chips := schema.Chips(State{"/failles", q}, schema.Parse(q))
	if len(chips) != 2 || chips[0].Edit == nil || chips[1].Edit == nil {
		t.Fatalf("puces : %+v", chips)
	}
	i := slices.IndexFunc(chips, func(c Chip) bool { return c.Field == "Paquet" })
	c := chips[i]
	if c.Op != "ne contient pas" || !c.Edit.Text || !c.Edit.Negated || c.Edit.Value != "ssl" || c.Edit.Path != "/failles" {
		t.Errorf("éditeur texte : %s %+v", c.Op, c.Edit)
	}
	if !slices.Contains(c.Edit.Keep, Hidden{ParamFilter, "gravite:est:haute"}) || slices.ContainsFunc(c.Edit.Keep, func(h Hidden) bool { return strings.HasPrefix(h.Value, "paquet:") }) {
		t.Errorf("champs conservés : %+v", c.Edit.Keep)
	}
}

// Deux choix oui/non se règlent d'un clic ; au-delà de quelques choix, on les cherche.
func TestMenuShapes(t *testing.T) {
	many := make([]Choice, longChoices+1)
	for i := range many {
		many[i] = Choice{strings.Repeat("a", i+1), "x"}
	}
	s := Schema[row]{
		{Key: "fixe", Kind: Enum, Choices: []Choice{{"oui", "Oui"}, {"non", "Non"}}},
		{Key: "cible", Kind: Enum, Choices: many},
	}
	m := s.Menus(State{Path: "/x"}, nil)
	if !m[0].Bool || m[0].Long || m[1].Bool || !m[1].Long {
		t.Errorf("menus : %+v", m)
	}
}
