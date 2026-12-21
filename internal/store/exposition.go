package store

import (
	"cmp"
	"strconv"
	"strings"

	"github.com/LightInn/argonis/internal/services"
)

// Exposition déclarée ou devinée.
//
// Argonis devine l'exposition par l'adresse d'écoute : 0.0.0.0 ou :: (toutes les interfaces),
// ou un port publié sur elles. Il ne voit ni le pare-feu ni le NAT. Dans une VM sur un pont
// privé, sur un nœud k3s ou derrière un pare-feu, presque tout écoute sur 0.0.0.0 : autant de
// faux « exposés », qui donnaient des gestes urgents et coupaient les règles de bruit.
//
// Deux corrections, dans cet ordre :
//   - une déclaration, par étiquette (exposition:interne ou exposition:internet), sur la cible
//     ou, à défaut, sur la machine qui la porte. Elle l'emporte : exposition:interne masque
//     toute exposition de la cible ; exposition:internet garde ce que dit l'adresse d'écoute ;
//   - sans déclaration, les adresses de la machine (report.Report.Addresses). Quand aucune
//     n'est publique, une écoute sur toutes les interfaces n'est qu'une exposition à vérifier :
//     le geste « Fermer » devient « Vérifier », pas urgent, et ses constats ne comptent plus
//     comme exposés. La détection ne fait que rétrograder, jamais masquer : une adresse
//     publique 1:1 d'hébergeur (AWS, GCP) n'apparaît pas sur la machine.

// Étiquettes d'exposition.
const (
	LabelInternal = "exposition:interne"
	LabelInternet = "exposition:internet"
)

// Exposition d'une cible (Target.Exposure).
const (
	ExposureInternal = "internal" // déclarée interne : rien n'est exposé
	ExposureInternet = "internet" // déclarée joignable d'Internet : l'adresse d'écoute fait foi
	ExposurePrivate  = "private"  // constaté : aucune adresse publique sur la machine
)

// ExposureLabel : le libellé d'une exposition.
func ExposureLabel(e string) string {
	switch e {
	case ExposureInternal:
		return "interne (déclarée)"
	case ExposureInternet:
		return "Internet (déclarée)"
	case ExposurePrivate:
		return "à vérifier (aucune adresse publique)"
	}
	return ""
}

// declaredExposure : l'exposition que disent les étiquettes ("" : aucune). Les deux à la fois :
// Internet, la plus prudente.
func declaredExposure(labels []string) string {
	switch {
	case HasLabel(labels, LabelInternet):
		return ExposureInternet
	case HasLabel(labels, LabelInternal):
		return ExposureInternal
	}
	return ""
}

// placeAndExpose range chaque cible (dossier, étiquettes) et décide de son exposition, avant
// que les services publics ne fassent des paquets exposés.
func (in *snapInputs) placeAndExpose() {
	declared := map[string]string{} // machine → déclaration de sa cible hôte
	private := map[string]bool{}    // machine → adresses connues, aucune publique
	for i := range in.targets {
		t := &in.targets[i]
		t.Folder, t.Labels = in.fleet.place(&t.Target, in.settings[t.ID])
		if t.Kind == KindHost {
			declared[t.Node] = declaredExposure(t.Labels)
			private[t.Node] = len(t.Addresses) > 0 && !services.HasPublicAddr(t.Addresses)
		}
	}
	for i := range in.targets {
		t := &in.targets[i]
		t.Exposure = cmp.Or(declaredExposure(t.Labels), declared[t.Node])
		if t.Exposure == "" && private[t.Node] {
			t.Exposure = ExposurePrivate
		}
		applyExposure(t, in.services[t.ID])
	}
}

// applyExposure : ce que l'exposition décidée change à la cible et à ses services.
func applyExposure(t *targetRow, hs []HostService) {
	switch t.Exposure {
	case ExposureInternal:
		t.exposedFlag = false
		for j := range hs {
			hs[j].Public = false
		}
	case ExposurePrivate:
		// Un domaine (Coolify) reste exposé : il passe par un relais que la machine ne voit pas.
		t.exposedFlag = strings.TrimSpace(t.CoolifyFQDN) != ""
		for j := range hs {
			hs[j].Unsure, hs[j].Public = hs[j].Public, false
		}
	}
}

// checkSteps : le geste « Vérifier » d'une base qui écoute sur toutes les interfaces d'une
// machine sans adresse publique. Ni commande ni urgence : sur un réseau privé, d'autres
// machines la joignent sans doute exprès ; seule une redirection la rendrait publique.
func checkSteps(a *Action, e *exposure, label string, ports []string, seen string) ([]string, string) {
	t := e.t
	a.Title = "Vérifier si " + label + " est joignable d'Internet sur " + t.Name + " (port " + strings.Join(ports, ", ") + " ouvert, aucune adresse publique)"
	a.Verify = "nc -zv <adresse publique> " + ports[0]
	addrs := "aucune n'est publique"
	if n := len(e.addrs); n > 0 {
		shown := e.addrs[:min(n, 4)]
		addrs = "aucune n'est publique (" + strings.Join(shown, ", ")
		if n > len(shown) {
			addrs += " et " + strconv.Itoa(n-len(shown)) + " autres"
		}
		addrs += ")"
	}
	rule := LabelInternal + "=node:" + t.Node
	return []string{
		"Constaté : " + seen + ", mais des adresses de la machine " + addrs + ". " +
			"Elle n'est joignable d'Internet que si un port lui est redirigé : box ou routeur, adresse publique 1:1 d'un hébergeur (AWS, GCP…), qui n'apparaît pas sur la machine.",
		"Vérifier depuis une machine hors de ce réseau : « nc -zv <adresse publique> " + ports[0] + " » doit échouer.",
		"Réseau privé : le déclarer par l'étiquette " + LabelInternal + " sur la machine (réglage « Étiquettes : règles », « " + rule + " » couvre aussi ses conteneurs) ; ce geste disparaît. " +
			"Joignable d'Internet : l'étiquette " + LabelInternet + " ramène le geste urgent « Fermer », avec sa commande.",
		"Même sur un réseau privé, toute machine du réseau la joint : si seules quelques-unes en ont besoin, la lier à l'adresse privée ou n'ouvrir le port qu'à elles par le pare-feu.",
	}, ""
}
