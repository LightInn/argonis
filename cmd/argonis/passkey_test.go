package main

import (
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/config"
)

// Le tunnel proposé par « argonis passkey add » vise l'adresse où le dashboard écoute vraiment :
// une écoute sur une adresse précise ne répond pas sur localhost.
func TestTunnelTarget(t *testing.T) {
	for listen, want := range map[string]string{
		"127.0.0.1:8484":       "ssh -L 8484:localhost:8484 serveur",
		"localhost:9000":       "ssh -L 9000:localhost:9000 serveur",
		"0.0.0.0:8484":         "ssh -L 8484:localhost:8484 serveur",
		":8484":                "ssh -L 8484:localhost:8484 serveur",
		"[::]:8484":            "ssh -L 8484:localhost:8484 serveur",
		"100.64.0.7:8484":      "ssh -L 8484:100.64.0.7:8484 serveur",
		"[fd7a::5]:8484":       "ssh -L 8484:[fd7a::5]:8484 serveur",
		"[::1]:8484":           "ssh -L 8484:[::1]:8484 serveur",
		"vpn.exemple.lan:8484": "ssh -L 8484:vpn.exemple.lan:8484 serveur",
	} {
		got := loginURL(config.Config{Listen: listen})
		if !strings.Contains(got, want) || !strings.HasPrefix(got, "http://localhost:") {
			t.Errorf("%s : %s", listen, got)
		}
	}
	if got := loginURL(config.Config{Listen: "100.64.0.7:8484", DashboardURL: "https://argonis.exemple.fr"}); got != "https://argonis.exemple.fr/connexion" {
		t.Errorf("adresse déclarée : %s", got)
	}
}
