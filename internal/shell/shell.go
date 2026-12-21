// Package shell écrit les valeurs qu'Argonis insère dans les commandes qu'il propose : un nom de
// compte, un chemin ou une unité lus sur une machine (peut-être compromise) ne doivent jamais
// être interprétés par le shell de qui copie la commande.
package shell

import "strings"

// Plain : s ne contient que des caractères qu'aucun shell n'interprète (sh, bash, zsh ou fish)
// et ne commence pas par un tiret (une valeur, pas une option) : il s'écrit tel quel, partout.
func Plain(s string) bool {
	return s != "" && !strings.HasPrefix(s, "-") && strings.Trim(s, plain) == ""
}

// Word rend s sous une forme qu'un shell POSIX (sh, bash, zsh) lit comme un seul mot, tel quel :
// nu s'il est Plain, sinon entre apostrophes, une apostrophe intérieure écrite avec une barre
// oblique inverse. fish lit autrement une barre oblique inverse entre apostrophes : une commande
// qui peut être collée dans fish ne passe ici qu'un texte sans apostrophe ni barre oblique.
func Word(s string) string {
	if Plain(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// plain : les caractères qu'aucun shell n'interprète.
const plain = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./:@%+=,-"
