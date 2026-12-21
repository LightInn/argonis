package store

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Fautes de frappe dans les listes : une étiquette d'une famille qui a un sens pour Argonis
// (« exposition:privé » au lieu de « exposition:interne ») ou un préfixe de motif proche d'un
// champ (« projet: » au lieu de « project: ») étaient acceptés sans rien dire. La machine
// restait alors « ouverte sur Internet » alors que le propriétaire la croyait déclarée interne.
// Ils sont refusés à la saisie, avec la valeur sans doute voulue. Rien ne change à la lecture :
// une liste déjà enregistrée reste lue telle quelle.

// Les valeurs des familles d'étiquettes qu'Argonis interprète.
const (
	valInterne  = "interne"
	valInternet = "internet"
	valProd     = "prod"
	valTest     = "test"
)

// labelFamilies : les familles d'étiquettes qu'Argonis interprète, et leurs valeurs.
var labelFamilies = map[string][]string{
	"exposition": {valInterne, valInternet},
	"env":        {valProd, valTest},
}

// labelWords : les mots qu'on écrit à la place d'une valeur connue.
var labelWords = map[string]string{
	"prive": valInterne, "private": valInterne, "internal": valInterne, "intern": valInterne, "local": valInterne,
	"lan": valInterne, "interieur": valInterne, "ferme": valInterne, "reseau": valInterne,
	"public": valInternet, "publique": valInternet, "externe": valInternet, "external": valInternet,
	"exterieur": valInternet, "wan": valInternet, "ouvert": valInternet, "expose": valInternet,
	"production": valProd, "prd": valProd, "testing": valTest, "tests": valTest,
}

// strictFamilies : les familles où toute autre valeur est une faute (env:staging, par exemple,
// reste une étiquette libre : elle ne change rien, mais elle range).
var strictFamilies = []string{"exposition"}

// CheckLabel refuse une étiquette d'une famille connue dont la valeur n'est pas reconnue,
// en disant celle qui était sans doute voulue.
// L'erreur enveloppe ErrInvalid.
func CheckLabel(l string) error {
	if msg := labelTypo(l); msg != "" {
		return fmt.Errorf("%w : %s", ErrInvalid, msg)
	}
	return nil
}

// labelTypo : ce qui ne va pas dans l'étiquette ("" : rien).
func labelTypo(l string) string {
	l = strings.TrimSpace(l)
	fam, val, ok := strings.Cut(strings.ToLower(l), ":")
	vals, known := labelFamilies[fam]
	if !ok || !known || slices.Contains(vals, val) {
		return ""
	}
	want := closest(val, vals, labelWords, slices.Contains(strictFamilies, fam))
	if want == "" && !slices.Contains(strictFamilies, fam) {
		return ""
	}
	all := fam + ":" + strings.Join(vals, " ou "+fam+":")
	if want == "" {
		return fmt.Sprintf("étiquette « %s » inconnue (%s)", l, all)
	}
	return fmt.Sprintf("étiquette « %s » inconnue, vouliez-vous « %s:%s » ? (%s)", l, fam, want, all)
}

// fieldWords : les mots qu'on écrit à la place d'un champ de motif.
var fieldWords = map[string]string{
	"projet": fieldProject, "projets": fieldProject, "noeud": fieldNode, "nœud": fieldNode, "machine": fieldNode,
	"hote": fieldNode, "hôte": fieldNode, "host": fieldNode, "espace": fieldNamespace, "ns": fieldNamespace,
	"grappe": fieldCluster, "nom": fieldName, "conteneur": fieldName, "container": fieldName,
}

// CheckLabelRule vérifie une règle d'étiquette : sa forme, ses motifs, et l'étiquette qu'elle pose.
func CheckLabelRule(l string) error {
	if err := CheckFleetRule(l); err != nil {
		return err
	}
	name, _, ok := strings.Cut(l, "=")
	if t := strings.TrimSpace(l); !ok || t == "" || strings.HasPrefix(t, "#") {
		return nil
	}
	if msg := labelTypo(name); msg != "" {
		return errors.New(msg)
	}
	return nil
}

// checkPatternPrefix refuse un motif « préfixe:… » dont le préfixe ressemble à un champ sans en
// être un. Un préfixe qui ne ressemble à rien reste un motif ordinaire.
func checkPatternPrefix(p string) error {
	pre, _, ok := strings.Cut(strings.TrimSpace(p), ":")
	pre = strings.ToLower(pre)
	if !ok || pre == "" || slices.Contains(fleetFields, pre) || strings.ContainsAny(pre, "*?[./") {
		return nil
	}
	if want := closest(pre, fleetFields, fieldWords, true); want != "" {
		return fmt.Errorf("« %s: » n'est pas un champ, vouliez-vous « %s: » ? (champs : %s)", pre, want, strings.Join(fleetFields, ", "))
	}
	return nil
}

// closest : la valeur connue que s désigne sans doute (un mot courant, ou à deux lettres près),
// "" si aucune. Sans strict (une famille dont les autres valeurs sont libres, comme env:), seule
// une lettre manquante ou changée compte : env:prod2, env:prod-eu ou env:testnet sont voulues.
func closest(s string, known []string, words map[string]string, strict bool) string {
	s = foldAccents(s)
	if w, ok := words[s]; ok {
		return w
	}
	if len([]rune(s)) < 3 {
		return ""
	}
	if !strict {
		return oneLetterOff(s, known)
	}
	best, dist := "", 3
	for _, k := range known {
		if d := editDistance(s, k); d < dist {
			best, dist = k, d
		}
	}
	if best != "" {
		return best
	}
	// Plus loin, un mot qui commence par la valeur connue, ou son début (« production », « proj »).
	for _, k := range known {
		if strings.HasPrefix(s, k) || strings.HasPrefix(k, s) {
			return k
		}
	}
	return ""
}

// oneLetterOff : la valeur connue dont s n'a qu'une lettre manquante ou changée (« pro »), "" si
// aucune ; une lettre de plus (« prod2 ») est voulue.
func oneLetterOff(s string, known []string) string {
	for _, k := range known {
		if len(s) <= len(k) && editDistance(s, k) == 1 {
			return k
		}
	}
	return ""
}

// foldAccents retire les accents des lettres françaises (« privé » → « prive »).
func foldAccents(s string) string {
	return strings.NewReplacer("é", "e", "è", "e", "ê", "e", "ë", "e", "à", "a", "â", "a", "î", "i", "ï", "i",
		"ô", "o", "ö", "o", "ù", "u", "û", "u", "ü", "u", "ç", "c", "œ", "oe").Replace(s)
}

// editDistance : la distance de Levenshtein, en lettres.
func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(rb)]
}
