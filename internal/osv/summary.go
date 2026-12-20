package osv

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// SummaryMax est la longueur maximale (en caractères) d'un résumé tiré des détails.
const SummaryMax = 160

// ShortSummary donne le résumé d'une fiche : le sien s'il existe, sinon la première phrase
// des détails, coupée à SummaryMax caractères. Les fiches DEBIAN-CVE-* n'ont pas de résumé,
// seulement le texte de la CVE dans leurs détails.
func ShortSummary(summary, details string) string {
	if strings.TrimSpace(summary) != "" {
		return summary
	}
	text := strings.Join(strings.Fields(details), " ")
	text = markerRe.ReplaceAllString(text, "")
	return clipWords(firstSentence(text), SummaryMax)
}

// markerRe : marqueurs des fiches CVE (« ** DISPUTED ** ») en tête du texte.
var markerRe = regexp.MustCompile(`^(\*\*\s*[A-Z ]+\s*\*\*\s*)+`)

// abbrevs : mots suivis d'un point qui ne terminent pas une phrase.
var abbrevs = []string{"e.g", "i.e", "etc", "vs", "inc", "ltd", "co", "no", "cf", "approx", "ver", "v"}

// firstSentence : le texte jusqu'au premier point suivi d'une espace et d'une majuscule
// (ou de la fin), hors abréviations et numéros de version.
func firstSentence(text string) string {
	for i := range len(text) {
		if text[i] != '.' && text[i] != '!' && text[i] != '?' {
			continue
		}
		if i+1 == len(text) {
			return text
		}
		if text[i+1] != ' ' {
			continue
		}
		next, _ := utf8.DecodeRuneInString(text[i+2:])
		if !unicode.IsUpper(next) && !unicode.IsDigit(next) && next != '(' {
			continue
		}
		if text[i] == '.' && abbreviation(text[:i]) {
			continue
		}
		return text[:i+1]
	}
	return text
}

// abbreviation : le mot qui précède le point est une abréviation connue.
func abbreviation(before string) bool {
	word := before[strings.LastIndexByte(before, ' ')+1:]
	word = strings.ToLower(strings.TrimLeft(word, "(\"'"))
	for _, a := range abbrevs {
		if word == a {
			return true
		}
	}
	return false
}

// clipWords coupe à n caractères, sur une fin de mot, avec « … ».
func clipWords(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)[:n-1]
	cut := string(r)
	if i := strings.LastIndexByte(cut, ' '); i > n/2 {
		cut = cut[:i]
	}
	return strings.TrimRight(cut, " ,;:") + "…"
}
