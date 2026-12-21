package shell

import "testing"

func TestWord(t *testing.T) {
	for in, want := range map[string]string{
		"web1":             "web1",
		"/etc/cron.d/x":    "/etc/cron.d/x",
		"nginx-1.27+deb12": "nginx-1.27+deb12",
		"a$(id -un)":       `'a$(id -un)'`,
		"l'autre fichier":  `'l'\''autre fichier'`,
		"sport = :22":      `'sport = :22'`,
		"":                 `''`,
		"`reboot`":         "'`reboot`'",
		"x;y":              `'x;y'`,
	} {
		if got := Word(in); got != want {
			t.Errorf("Word(%q) = %s, attendu %s", in, got, want)
		}
	}
}
