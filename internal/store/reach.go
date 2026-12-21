package store

import (
	"strconv"
	"strings"
)

// Joignabilité d'un service : une seule vérité pour tout ce qui la dit.
//
// La fiche de la machine (compte des services, ligne de chacun), les étapes des gestes, le nom
// des gestes « expose » dans le plan et l'API (reach) tirent leurs mots d'ici. « Ouvert sur
// Internet » seulement quand rien ne dit le contraire : adresse publique sur la machine, cloud à
// NAT 1:1, déclaration exposition:internet, ou machine qui ne donne pas ses adresses (secondaire
// plus ancien). Sans adresse publique, un service qui écoute sur toutes les interfaces n'est
// qu'« à vérifier » (exposition.go) : ni bonus d'exposition, ni urgence, ni alerte.

// Joignabilité d'un service (HostService.Reach, ActionService.Reach, champ reach de l'API).
const (
	ReachNone     = ""         // n'écoute sur aucun port connu
	ReachLocal    = "local"    // boucle locale ou adresse privée seulement
	ReachCheck    = "check"    // toutes les interfaces d'une machine sans adresse publique : à vérifier
	ReachInternet = "internet" // ouvert sur Internet
)

// reachOf : la joignabilité d'un service qui écoute (listens), en public ou non, peut-être à
// vérifier.
func reachOf(public, unsure, listens bool) string {
	switch {
	case public && unsure:
		return ReachCheck
	case public:
		return ReachInternet
	case listens:
		return ReachLocal
	}
	return ReachNone
}

// Reach : la joignabilité du service.
func (h HostService) Reach() string { return reachOf(h.Public, h.Unsure, len(h.Listen) > 0) }

// ReachLabel : ce que dit la ligne du service, ports compris (« écoute en public : 5432 »).
// Ouvert ou à vérifier, seulement les ports ouverts : le 9300 d'Elasticsearch lié à la boucle
// locale n'est pas « en public » à côté du 9200 (QA 9).
func (h HostService) ReachLabel() string {
	reach := h.Reach()
	if reach == ReachInternet || reach == ReachCheck {
		return ReachLabel(reach, publicPorts(&h))
	}
	return ReachLabel(reach, h.Ports())
}

// ReachLabel : ce que dit la ligne d'un service selon sa joignabilité ("" : n'écoute pas).
func ReachLabel(reach string, ports []string) string {
	var s string
	switch reach {
	case ReachInternet:
		s = "écoute en public"
	case ReachCheck:
		s = "écoute sur toutes les interfaces (à vérifier)"
	case ReachLocal:
		s = "écoute en local"
	default:
		return ""
	}
	if len(ports) > 0 {
		s += " : " + strings.Join(ports, ", ")
	}
	return s
}

// ReachCount : le compte de la fiche (« 2 ouverts sur Internet », « 1 écoute sur toutes les
// interfaces (à vérifier) ») ; "" sans service.
func ReachCount(reach string, n int) string {
	if n <= 0 {
		return ""
	}
	var one, many string
	switch reach {
	case ReachInternet:
		one, many = "ouvert sur Internet", "ouverts sur Internet"
	case ReachCheck:
		one, many = "écoute sur toutes les interfaces (à vérifier)", "écoutent sur toutes les interfaces (à vérifier)"
	default:
		return ""
	}
	if n > 1 {
		return strconv.Itoa(n) + " " + many
	}
	return "1 " + one
}

// ExposeNouns : le nom des gestes « expose » (singulier, pluriel) dans le plan, selon combien
// ferment une base ouverte sur Internet (open) et combien en vérifient une (check).
func ExposeNouns(open, check int) [2]string {
	switch {
	case check == 0:
		return [2]string{"base ouverte sur Internet", "bases ouvertes sur Internet"}
	case open == 0:
		return [2]string{"base joignable d'Internet, à vérifier", "bases joignables d'Internet, à vérifier"}
	}
	return [2]string{"base ouverte sur Internet ou à vérifier", "bases ouvertes sur Internet ou à vérifier"}
}

// InternetLabel : le compte des services ouverts sur Internet ("" : aucun).
func (s ServicesSummary) InternetLabel() string { return ReachCount(ReachInternet, s.Internet) }

// ToCheckLabel : le compte des services à vérifier ("" : aucun).
func (s ServicesSummary) ToCheckLabel() string { return ReachCount(ReachCheck, s.ToCheck) }
