// Package impact range une faille dans une catégorie d'impact lisible d'un coup d'œil
// (perte de contrôle, attaque des clients, base de données, interruption de service…)
// et dit où elle en est (alerte, ouverte, patchée). Le classement est une heuristique
// sur le texte de la fiche : il sert à trier et à titrer une alerte, jamais à écarter.
package impact

import (
	"regexp"
	"regexp/syntax"
	"strings"
)

// Tag est une catégorie d'impact.
type Tag struct {
	Code  string // RCE, TAKEOVER, CLIENT, DB, LEAK, CORRUPTION, BLACKOUT, VULN
	Label string // explication en français
}

// Les catégories, de la plus grave à la moins grave.
var (
	RCE        = Tag{"RCE", "exécution de code à distance : perte de contrôle du projet"}
	Takeover   = Tag{"TAKEOVER", "prise de contrôle : contournement d'authentification ou élévation de privilèges"}
	Client     = Tag{"CLIENT", "attaque des clients du site (code malveillant, vol de session ou de cryptomonnaie)"}
	DB         = Tag{"DB", "attaque sur la base de données (injection SQL ou NoSQL)"}
	Leak       = Tag{"LEAK", "fuite de données ou de secrets"}
	Corruption = Tag{"CORRUPTION", "corruption : écriture de fichiers ou de mémoire, intégrité des données"}
	Blackout   = Tag{"BLACKOUT", "interruption de service possible (déni de service, plantage)"}
	Other      = Tag{"VULN", "faille sans catégorie d'impact identifiée"}
)

// All liste les catégories, pour la documentation et les tests.
var All = []Tag{RCE, Takeover, Client, DB, Leak, Corruption, Blackout, Other}

type rule struct {
	tag  Tag
	re   *regexp.Regexp
	lits []string // l'un d'eux figure dans tout texte qui correspond (en minuscules ; nil : aucun préfiltre)
}

func re(s string) *regexp.Regexp { return regexp.MustCompile(`(?i)` + s) }

// Une expression insensible à la casse parcourt le texte octet par octet, et une fiche longue
// qui ne correspond à rien était lue sept fois en entier. Chaque règle porte donc les mots dont
// l'un apparaît forcément dans un texte qui lui correspond, tirés de l'expression elle-même :
// sans aucun d'eux (recherche rapide), l'expression n'est pas lancée. Le résultat ne change pas.
func withLits(rs []rule) []rule {
	for i := range rs {
		re, err := syntax.Parse(rs[i].re.String(), syntax.Perl)
		if err != nil {
			panic(err) // l'expression vient d'être compilée : impossible
		}
		rs[i].lits = required(re.Simplify())
	}
	return rs
}

// required : des littéraux dont au moins un figure dans tout texte qui correspond à re ;
// nil si on ne sait pas le dire (alors pas de préfiltre).
func required(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		return []string{strings.ToLower(string(re.Rune))}
	case syntax.OpCapture, syntax.OpPlus:
		return required(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return required(re.Sub[0])
		}
	case syntax.OpAlternate:
		return requiredAny(re.Sub)
	case syntax.OpConcat:
		return requiredBest(re.Sub)
	default: // classes, répétitions facultatives, ancres : rien d'obligatoire
	}
	return nil
}

// requiredAny : une alternative ; chaque branche doit avoir ses littéraux.
func requiredAny(subs []*syntax.Regexp) []string {
	var out []string
	for _, sub := range subs {
		l := required(sub)
		if l == nil {
			return nil
		}
		out = append(out, l...)
	}
	return out
}

// requiredBest : une suite ; toute partie obligatoire convient, on garde la plus sélective
// (celle dont le littéral le plus court est le plus long).
func requiredBest(subs []*syntax.Regexp) []string {
	var best []string
	for _, sub := range subs {
		if l := required(sub); l != nil && (best == nil || shortest(l) > shortest(best)) {
			best = l
		}
	}
	return best
}

func shortest(ls []string) int {
	n := len(ls[0])
	for _, l := range ls[1:] {
		n = min(n, len(l))
	}
	return n
}

// L'ordre compte : la première catégorie qui correspond gagne.
var rules = withLits([]rule{
	{tag: RCE, re: re(`remote code execution|\brce\b|arbitrary code|code execution|execute (arbitrary )?(code|commands?)|command injection|os command|shell injection|code injection|insecure deserialization|deserialization of untrusted|unsafe deserialization|template injection`)},
	{tag: DB, re: re(`sql injection|sqli\b|nosql injection|\bsql\b.{0,30}inject`)},
	{tag: Takeover, re: re(`privilege escalation|escalat\w+ of privilege|elevation of privilege|authentication bypass|auth(entication|orization)? bypass|bypass (the )?auth|improper authentication|missing authentication|account takeover|hard-?coded (credential|password)|default (credential|password)|sandbox escape|container escape`)},
	{tag: Client, re: re(`cross-site scripting|\bxss\b|cross-site request forgery|\bcsrf\b|session (hijack|fixation)|clickjacking|open redirect|steal\w*|crypto ?(currency )?(stealer|miner|drainer|wallet)|wallet|drainer|skimmer|malicious (code|package|payload)|supply[- ]chain|embedded malicious|credential harvest`)},
	{tag: Leak, re: re(`information (disclosure|leak|exposure)|sensitive (information|data)|exposure of|disclos\w+ of|leak\w*|path traversal|directory traversal|arbitrary file read|local file (read|inclusion)|\blfi\b|server-side request forgery|\bssrf\b|\bxxe\b|xml external entit|out-of-bounds read|out of bounds read|timing (attack|side)|side[- ]channel`)},
	{tag: Corruption, re: re(`arbitrary file (write|overwrite|upload|delet)|file upload|overwrit\w+|memory corruption|heap (buffer )?overflow|stack (buffer )?overflow|buffer overflow|use[- ]after[- ]free|double free|out-of-bounds write|out of bounds write|prototype pollution|tamper\w*|integrity|mass assignment|data corruption|request smuggling|response splitting|header injection|crlf injection`)},
	{tag: Blackout, re: re(`denial[- ]of[- ]service|\bdos\b|\bddos\b|resource exhaustion|uncontrolled resource|excessive (memory|cpu|resource)|infinite loop|crash|panic|\bhang\b|unbounded|regular expression denial|\bredos\b|memory leak|null pointer|nil pointer|algorithmic complexity|zip bomb|decompression bomb`)},
})

// Classify renvoie la catégorie d'impact d'après l'identifiant, le résumé et la description.
// Un paquet signalé comme malveillant (identifiant MAL-) est toujours une attaque des clients
// ou de la chaîne d'approvisionnement.
func Classify(id, summary, details string) Tag {
	if strings.HasPrefix(strings.ToUpper(id), "MAL-") {
		return Client
	}
	// Le résumé fait foi ; la description sert quand il ne dit rien d'utile. On la limite
	// pour que les liens et exemples d'un long texte ne faussent pas le classement.
	if t, ok := match(summary); ok {
		return t
	}
	if len(details) > 4000 {
		details = details[:4000]
	}
	if t, ok := match(details); ok {
		return t
	}
	return Other
}

// Rules identifie les règles de Classify : son résultat, rangé avec la fiche, est à
// recalculer quand elles changent.
func Rules() string {
	var b strings.Builder
	for _, r := range rules {
		b.WriteString(r.tag.Code + "=" + r.re.String() + "\n")
	}
	return b.String()
}

func match(s string) (Tag, bool) {
	if s == "" {
		return Other, false
	}
	// ſ et le signe kelvin se confondent avec s et k sans être de l'ASCII : avec eux, pas de préfiltre.
	exotic := strings.Contains(s, "\u017f") || strings.Contains(s, "\u212a")
	for _, r := range rules {
		if r.lits != nil && !exotic && !containsAny(s, r.lits) {
			continue
		}
		if r.re.MatchString(s) {
			return r.tag, true
		}
	}
	return Other, false
}

func containsAny(s string, lits []string) bool {
	for _, l := range lits {
		if containsFold(s, l) {
			return true
		}
	}
	return false
}

// containsFold : s contient sub (en minuscules ASCII), à la casse ASCII près, sans copier s.
func containsFold(s, sub string) bool {
	if sub == "" {
		return true
	}
	first, upper := sub[0], sub[0]
	if 'a' <= first && first <= 'z' {
		upper = first - 'a' + 'A'
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		// Saut rapide jusqu'à la première lettre possible (minuscule ou majuscule).
		j := strings.IndexAny(s[i:len(s)-len(sub)+1], string([]byte{first, upper}))
		if j < 0 {
			return false
		}
		i += j
		k := 1
		for k < len(sub) && lower(s[i+k]) == sub[k] {
			k++
		}
		if k == len(sub) {
			return true
		}
	}
	return false
}

func lower(b byte) byte {
	if 'A' <= b && b <= 'Z' {
		return b + 'a' - 'A'
	}
	return b
}

// Statuts d'une faille dans une alerte.
const (
	StatusAlert   = "alerte"  // annoncée mais pas (encore) de CVE : avis de sécurité, paquet malveillant
	StatusOpen    = "ouverte" // CVE publiée, pas de correctif
	StatusPatched = "patchée" // un correctif existe
)

// Status dit où en est la faille : fixed est la première version corrigée, ou "".
func Status(cves []string, fixed string) string {
	switch {
	case fixed != "":
		return StatusPatched
	case len(cves) == 0:
		return StatusAlert
	default:
		return StatusOpen
	}
}
