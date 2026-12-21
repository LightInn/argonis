// Package shell écrit les valeurs qu'Argonis insère dans les commandes qu'il propose : un nom de
// compte, un chemin ou une unité lus sur une machine (peut-être compromise) ne doivent jamais
// être interprétés par le shell de qui copie la commande.
package shell

import "strings"

// Word rend s sous une forme que le shell lit comme un seul mot, tel quel : nu s'il ne contient
// que des caractères ordinaires, sinon entre apostrophes (une apostrophe s'écrit '\”).
func Word(s string) string {
	// Un mot qui commence par un tiret reste entre apostrophes : visible comme valeur, pas
	// comme une option écrite par Argonis.
	if s != "" && !strings.HasPrefix(s, "-") && strings.Trim(s, plain) == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// plain : les caractères qu'aucun shell n'interprète.
const plain = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./:@%+=,-"
