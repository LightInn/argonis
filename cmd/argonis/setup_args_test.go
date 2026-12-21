package main

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/setup"
	"github.com/LightInn/argonis/internal/web"
)

// installArgs : les arguments que deploy/install.sh passe à « argonis setup » quand il n'y a pas
// de terminal (cloud-init, Ansible, ssh hôte '…'), pour la commande donnée après « sh -s -- ».
func installArgs(t *testing.T, cmd string) []string {
	t.Helper()
	script, err := os.ReadFile("../../deploy/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s*exec /usr/local/bin/argonis setup (.*)"\$@"\s*$`).FindAllStringSubmatch(string(script), -1)
	if len(m) == 0 {
		t.Fatal("deploy/install.sh ne lance plus argonis setup comme attendu")
	}
	// La dernière branche est celle sans terminal.
	pre := strings.Fields(m[len(m)-1][1])
	_, after, ok := strings.Cut(cmd, " sh -s -- ")
	if !ok {
		t.Fatalf("commande sans « sh -s -- » : %s", cmd)
	}
	return append(pre, strings.Fields(after)...)
}

// La commande d'ajout d'un secondaire, telle que le dashboard la donne et que le README la
// montre, installe un secondaire avec son jeton, même sans terminal.
func TestSetupArgsSecondaryWithoutTerminal(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	line := regexp.MustCompile(`curl [^\n]*\| sudo sh -s -- secondaire --token \S+`).Find(readme)
	if line == nil {
		t.Fatal("README : commande d'ajout d'un secondaire introuvable")
	}
	cmds := map[string]string{
		"README":                  string(line),
		"JoinCommand":             web.JoinCommand("https://principal:8485", "argonis1.essai"),
		"JoinCommand --dry-run":   web.JoinCommand("https://principal:8485", "argonis1.essai") + " --dry-run",
		"--dry-run avant le rôle": "curl x | sudo sh -s -- --dry-run secondaire --token argonis1.essai",
	}
	for name, cmd := range cmds {
		args := installArgs(t, cmd)
		o, err := parseSetupArgs(args)
		if err != nil {
			t.Fatalf("%s %q : %v", name, args, err)
		}
		if o.role != setup.Secondary || !strings.HasPrefix(o.token, "argonis1.") || !o.yes {
			t.Errorf("%s %q : rôle %q, jeton %q, yes %v ; attendu un secondaire avec son jeton", name, args, o.role, o.token, o.yes)
		}
		if strings.Contains(cmd, "--dry-run") && !o.dry {
			t.Errorf("%s %q : --dry-run ignoré", name, args)
		}
	}
}

func TestSetupArgsRoleAnywhere(t *testing.T) {
	cases := []struct {
		args  []string
		role  string
		token string
		dry   bool
	}{
		{args: nil},
		{args: []string{"--yes"}},
		{args: []string{"secondaire", "--token", "argonis1.a"}, role: setup.Secondary, token: "argonis1.a"},
		{args: []string{"--token", "argonis1.a", "secondary"}, role: setup.Secondary, token: "argonis1.a"},
		{args: []string{"--yes", "principal", "--dry-run"}, role: setup.Primary, dry: true},
		{args: []string{"--yes", "--name", "vps2", "primary"}, role: setup.Primary},
	}
	for _, c := range cases {
		o, err := parseSetupArgs(c.args)
		if err != nil {
			t.Fatalf("%q : %v", c.args, err)
		}
		if o.role != c.role || o.token != c.token || o.dry != c.dry {
			t.Errorf("%q : rôle %q jeton %q dry %v ; attendu %q %q %v", c.args, o.role, o.token, o.dry, c.role, c.token, c.dry)
		}
	}
}

// Un argument qui n'est pas compris arrête tout : jamais installer autre chose que demandé.
func TestSetupArgsUnknownFails(t *testing.T) {
	for _, args := range [][]string{
		{"--yes", "secondair", "--token", "argonis1.a"},
		{"--yes", "secondaire", "principal"},
		{"--yes", "secondaire", "--token", "argonis1.a", "reste"},
		{"--yes", "secondaire", "--jeton", "argonis1.a"},
		{"--yes", "principal", "principal"},
		{"--yes", "principal", "--token", "argonis1.a"},
	} {
		if o, err := parseSetupArgs(args); err == nil {
			t.Errorf("%q accepté (rôle %q, jeton %q)", args, o.role, o.token)
		}
	}
}
