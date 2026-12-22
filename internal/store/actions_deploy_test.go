package store

import (
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// QA 9 : le docker.io de Debian 12 n'a que docker-compose (v1). La commande suit la version de
// Compose lue sur le conteneur ; inconnue, elle donne aussi la forme v1.
func TestComposeVersionCommand(t *testing.T) {
	d := &report.Deploy{Runtime: report.RuntimeDocker, Manager: report.ManagerCompose, ComposeDir: "/srv/app", Service: "web"}
	cases := []struct {
		version, cmd, redeploy, hint string
	}{
		{"1.29.2", "cd /srv/app && docker-compose pull web && docker-compose up -d web", "docker-compose build --pull web && docker-compose up -d web.", ""},
		{"2.29.7", "cd /srv/app && docker compose pull web && docker compose up -d web", "docker compose build --pull web && docker compose up -d web.", ""},
		{
			"", "cd /srv/app && docker compose pull web && docker compose up -d web", "docker compose build --pull web && docker compose up -d web.",
			"Avec l'ancien Compose v1 (docker-compose, avec un tiret) : docker-compose build --pull web && docker-compose up -d web.",
		},
	}
	for _, c := range cases {
		d.ComposeVersion = c.version
		if got := composeCmd(d); got != c.cmd {
			t.Errorf("%q : commande %q, attendu %q", c.version, got, c.cmd)
		}
		steps := strings.Join(redeployOn(d, nil, false), " ")
		if !strings.Contains(steps, c.redeploy) || (c.hint == "") != !strings.Contains(steps, "Compose v1") || !strings.Contains(steps, c.hint) {
			t.Errorf("%q : étapes %q", c.version, steps)
		}
	}
}
