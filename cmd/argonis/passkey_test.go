package main

import (
	"strings"
	"testing"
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
		got := loginHelp("", listen)
		port, _, _ := strings.Cut(strings.TrimPrefix(want, "ssh -L "), ":")
		if !strings.Contains(got, want) || !strings.Contains(got, "http://localhost:"+port+"/connexion") {
			t.Errorf("%s :\n%s", listen, got)
		}
	}
}

// L'adresse affichée est celle du dashboard réglé, avec son schéma : jamais un https forcé
// sur une adresse qui n'en a pas (QA : http://localhost:8613 devenait https://localhost:8613).
func TestLoginHelp(t *testing.T) {
	for _, c := range []struct {
		name, base, listen string
		want, not          []string
	}{
		{
			"domaine en HTTPS", "https://argonis.exemple.fr/", "127.0.0.1:8484",
			[]string{"https://argonis.exemple.fr/connexion"},
			[]string{"ssh -L", "localhost"},
		},
		{
			"localhost en clair", "http://localhost:8613", "127.0.0.1:8613",
			[]string{"http://localhost:8613/connexion", "ssh -L 8613:localhost:8613 serveur"},
			[]string{"https://"},
		},
		{
			"adresse IP en clair", "http://203.0.113.5:8484", "0.0.0.0:8484",
			[]string{"http://203.0.113.5:8484/connexion", "adresse IP", "ssh -L 8484:localhost:8484 serveur", "http://localhost:8484/connexion"},
			[]string{"https://203"},
		},
		{
			"domaine en clair", "http://argonis.exemple.fr", "0.0.0.0:8484",
			[]string{"http://argonis.exemple.fr/connexion", "demande HTTPS", "ssh -L 8484:localhost:8484 serveur"},
			nil,
		},
		{
			"écoute locale", "", "127.0.0.1:8484",
			[]string{"n'écoute que sur ce serveur", "ssh -L 8484:localhost:8484 serveur", "http://localhost:8484/connexion"},
			[]string{"https://"},
		},
		{
			"écoute sur toutes les adresses", "", "0.0.0.0:8484",
			[]string{"http://<adresse du serveur>:8484", "en clair", "ssh -L 8484:localhost:8484 serveur"},
			nil,
		},
		{
			"écoute sur un VPN", "", "100.64.0.7:8484",
			[]string{"http://100.64.0.7:8484", "ssh -L 8484:100.64.0.7:8484 serveur"},
			nil,
		},
	} {
		got := loginHelp(c.base, c.listen)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s : %q manque dans\n%s", c.name, w, got)
			}
		}
		for _, n := range c.not {
			if strings.Contains(got, n) {
				t.Errorf("%s : %q de trop dans\n%s", c.name, n, got)
			}
		}
	}
}
