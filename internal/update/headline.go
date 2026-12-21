package update

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// Ce qu'apporte une version, en quelques mots, tiré de ses notes (la section du journal des
// changements que la release GitHub reprend) : la première nouveauté, sinon la première
// correction, réduite à sa première proposition. Rien n'est inventé : sans notes, rien.

// headlineMax borne la phrase, lue dans le titre d'un geste et dans le rapport de la semaine.
const headlineMax = 90

var (
	mdLink = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
	// boldLead : « **Zone :** la suite » ; la zone dit de quoi il s'agit.
	boldLead = regexp.MustCompile(`^\*\*([^*]+?)\s*:?\*\*\s*:?\s*`)
)

// Headline rend ce qu'apporte une version d'après ses notes ("" : rien d'exploitable).
func Headline(notes string) string {
	first, fallback := "", ""
	news := false
	for l := range strings.SplitSeq(notes, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "#"):
			news = strings.Contains(strings.ToLower(l), "nouveaut")
		case strings.HasPrefix(l, "- ") || strings.HasPrefix(l, "* "):
			item := strings.TrimSpace(l[2:])
			if news && first == "" {
				first = item
			}
			if fallback == "" {
				fallback = item
			}
		}
	}
	if first == "" {
		first = fallback
	}
	return clause(first)
}

// clause réduit une entrée du journal à sa première proposition, sans mise en forme.
func clause(s string) string {
	if m := boldLead.FindStringSubmatch(s); m != nil {
		// La zone en gras suffit quand elle dit déjà ce qui change ; sinon elle introduit la suite.
		if utf8.RuneCountInString(m[1]) >= 25 {
			return trimTo(plain(m[1]))
		}
		s = m[1] + " : " + s[len(m[0]):]
	}
	s = plain(s)
	// La première proposition : jusqu'au premier « : », « ; » ou point qui suit au moins
	// 25 caractères (« Chart Helm : … » garde ce qui suit les deux-points).
	cut := len(s)
	for _, sep := range []string{" : ", " ; ", ". ", " (", " — "} {
		from := 0
		for {
			i := strings.Index(s[from:], sep)
			if i < 0 {
				break
			}
			i += from
			if utf8.RuneCountInString(s[:i]) >= 25 {
				cut = min(cut, i)
				break
			}
			from = i + len(sep)
		}
	}
	return trimTo(strings.TrimRight(s[:cut], ".:; "))
}

// plain retire la mise en forme Markdown : liens, code, gras.
func plain(s string) string {
	s = mdLink.ReplaceAllString(s, "$1")
	s = strings.NewReplacer("**", "", "`", "", "__", "").Replace(s)
	return strings.Join(strings.Fields(s), " ")
}

// trimTo coupe à headlineMax caractères, sur un mot.
func trimTo(s string) string {
	r := []rune(s)
	if len(r) <= headlineMax {
		return s
	}
	cut := string(r[:headlineMax])
	if i := strings.LastIndex(cut, " "); i > headlineMax/2 {
		cut = cut[:i]
	}
	return strings.TrimRight(cut, " ,;:") + "…"
}

// Published : une version publiée du serveur, avec ce qu'elle apporte en quelques mots.
type Published struct {
	Tag      string `json:"tag"`
	Date     string `json:"date,omitempty"`
	Headline string `json:"headline,omitempty"`
}

// Releases rend, parmi des notes de releases, celles du serveur (tags vX.Y.Z officiels, sans
// celles de l'application desktop), la plus récente d'abord, chacune avec sa phrase.
func Releases(notes []Note) []Published {
	var out []Published
	for _, n := range notes {
		if !strings.HasPrefix(n.Tag, "v") || !Official(n.Tag) {
			continue
		}
		out = append(out, Published{Tag: n.Tag, Date: n.Date, Headline: Headline(n.Notes)})
	}
	return out
}
