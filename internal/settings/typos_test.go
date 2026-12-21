package settings

import (
	"strings"
	"testing"
)

// Les listes de règles refusent une faute de frappe muette, avec la valeur voulue : un préfixe
// de motif proche d'un champ, et l'étiquette mal écrite d'une famille connue.
func TestRuleTyposRefused(t *testing.T) {
	folders, _ := Lookup(KeyFolders)
	labels, _ := Lookup(KeyLabels)
	if _, err := Validate(folders, "shop=projet:shop*"); err == nil || !strings.Contains(err.Error(), "vouliez-vous « project: »") {
		t.Errorf("préfixe : %v", err)
	}
	if _, err := Validate(labels, "exposition:privé=node:db1"); err == nil || !strings.Contains(err.Error(), "vouliez-vous « exposition:interne »") {
		t.Errorf("étiquette : %v", err)
	}
	// Une règle de dossier peut porter n'importe quel nom, même « exposition:privé ».
	if _, err := Validate(folders, "exposition:privé=node:db1"); err != nil {
		t.Errorf("nom de dossier : %v", err)
	}
	if v, err := Validate(labels, "exposition:interne=node:db1\nenv:staging=project:recette*"); err != nil || !strings.Contains(v, "env:staging") {
		t.Errorf("règles justes : %q %v", v, err)
	}
}
