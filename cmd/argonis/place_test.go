package main

import (
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/where"
)

var podPlace = where.Place{Kind: where.Pod, Namespace: "plateforme", Release: "argonis-prod"}

// passkey add dans un pod : ni tunnel SSH ni serveur, kubectl port-forward ou l'Ingress.
func TestPodLoginHelp(t *testing.T) {
	got := podLoginHelp("", podPlace, "8484")
	if !strings.Contains(got, "kubectl -n plateforme port-forward svc/argonis-prod 8484") || !strings.Contains(got, "http://localhost:8484/connexion") ||
		!strings.Contains(got, "ingress.host") || strings.Contains(got, "ssh") {
		t.Errorf("sans adresse : %q", got)
	}
	if got := podLoginHelp("https://argonis.exemple.org/", podPlace, "8484"); !strings.Contains(got, "https://argonis.exemple.org/connexion") || strings.Contains(got, "port-forward") {
		t.Errorf("avec l'Ingress : %q", got)
	}
}

// Les commandes de machine (assistant, mise à jour, redémarrage) disent dans un pod ce qui en
// tient lieu, sans sudo ni systemctl.
func TestNotOnMachine(t *testing.T) {
	for name, want := range map[string]string{
		"update":  "helm upgrade argonis-prod " + where.Chart + " -n plateforme --reuse-values",
		"restart": "kubectl -n plateforme rollout restart deploy/argonis-prod",
		"setup":   "valeurs du chart",
	} {
		got := notOnMachine(name, podPlace)
		if !strings.Contains(got, want) || strings.Contains(got, "sudo") || strings.Contains(got, "systemctl") {
			t.Errorf("%s : %q", name, got)
		}
	}
	if got := notOnMachine("update", where.Place{Kind: where.Container}); !strings.Contains(got, "image") {
		t.Errorf("conteneur : %q", got)
	}
}
