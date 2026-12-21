package store

import (
	"errors"
	"strings"
	"testing"
)

// Une étiquette d'une famille connue mal écrite est refusée avec la valeur voulue ; une
// étiquette libre, ou une valeur libre d'env:, passe.
func TestCheckLabel(t *testing.T) {
	for l, want := range map[string]string{
		"exposition:privé":     "exposition:interne",
		"exposition:private":   "exposition:interne",
		"exposition:intern":    "exposition:interne",
		"exposition:public":    "exposition:internet",
		"exposition:internett": "exposition:internet",
		"env:production":       "env:prod",
		"env:tests":            "env:test",
		"Exposition:Publique":  "exposition:internet",
	} {
		err := CheckLabel(l)
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "vouliez-vous « "+want+" »") {
			t.Errorf("%s : %v, attendu %s", l, err, want)
		}
	}
	if err := CheckLabel("exposition:zzz"); err == nil || strings.Contains(err.Error(), "vouliez-vous") {
		t.Errorf("exposition:zzz : refusée sans valeur proche, %v", err)
	}
	// env: est libre : seule une lettre manquante ou changée y est une faute (env:pro, env:tset non).
	if err := CheckLabel("env:pro"); err == nil || !strings.Contains(err.Error(), "« env:prod »") {
		t.Errorf("env:pro : %v", err)
	}
	for _, l := range []string{
		"exposition:interne", "exposition:internet", "env:prod", "env:test", "env:staging", "client:x", "prod", "équipe:web",
		"env:prod-eu", "env:prod2", "env:testnet", "env:test-a", "env:preprod", "env:dev",
	} {
		if err := CheckLabel(l); err != nil {
			t.Errorf("%s : %v", l, err)
		}
	}
}

// Un préfixe de motif proche d'un champ est refusé ; un motif ordinaire qui contient « : »
// passe, comme une règle juste.
func TestCheckFleetRulePrefix(t *testing.T) {
	for l, want := range map[string]string{
		"shop=projet:shop*":       "project:",
		"db=noeud:db1*":           "node:",
		"db=nodes:db1*":           "node:",
		"k=grappe:prod":           "cluster:",
		"k=clustre:prod":          "cluster:",
		"web=project:web,imgae:x": "image:",
	} {
		err := CheckFleetRule(l)
		if err == nil || !strings.Contains(err.Error(), "vouliez-vous « "+want+" »") {
			t.Errorf("%s : %v, attendu %s", l, err, want)
		}
	}
	for _, l := range []string{"shop=project:shop*", "db=node:db1*,name:pg*", "x=web*", "x=h1/host", "x=*:5432", "# projet:shop", ""} {
		if err := CheckFleetRule(l); err != nil {
			t.Errorf("%s : %v", l, err)
		}
	}
	// Une règle d'étiquette vérifie aussi l'étiquette posée.
	if err := CheckLabelRule("exposition:privé=node:db1"); err == nil || !strings.Contains(err.Error(), "exposition:interne") {
		t.Errorf("règle d'étiquette : %v", err)
	}
	if err := CheckLabelRule("exposition:interne=node:db1"); err != nil {
		t.Errorf("règle juste : %v", err)
	}
}
