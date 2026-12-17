package main

import "testing"

// Chaque issue de `argonis update` laisse un état final : le dashboard pose « en cours »
// avant de lancer la commande, et ne le retire que si elle l'écrit.
func TestUpdateOutcome(t *testing.T) {
	for _, c := range []struct {
		name          string
		newer, force  bool
		explicit      string
		euid          int
		proceed       bool
		state, within string
	}{
		{"déjà à jour", false, false, "", 0, false, "ok", "déjà à jour"},
		{"forcée", false, true, "", 0, true, "", ""},
		{"version précise", false, false, "v0.3.0", 0, true, "", ""},
		{"nouvelle version", true, false, "", 0, true, "", ""},
		{"pas root", true, false, "", 1000, false, "error", "root"},
	} {
		proceed, state, msg := updateOutcome(c.newer, c.force, c.explicit, c.euid, "v0.7.0")
		if proceed != c.proceed || state != c.state || (c.within != "" && !contains(msg, c.within)) {
			t.Errorf("%s : %v %q %q", c.name, proceed, state, msg)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
