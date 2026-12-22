package store

import (
	"cmp"
	"slices"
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
//     n'est publique, un service qui écoute sur toutes les interfaces n'est qu'à vérifier : le
//     geste « Fermer » de sa base devient « Vérifier », pas urgent, et ses failles perdent le
//     bonus d'exposition (une exposition non prouvée ne rend ni urgent ni alerté). Les ports
//     publiés des conteneurs ne changent pas : leur exposition reste celle de l'adresse
//     d'écoute. Sur un cloud qui traduit une adresse publique 1:1 sans qu'elle apparaisse sur
//     la machine (report.Report.Cloud : AWS, GCP, Azure, Oracle…), l'absence d'adresse publique
//     ne prouve rien : pas de rétrogradation. exposition:internet rend le bonus.
//
// Un pod publié par Kubernetes (NodePort, LoadBalancer, hostPort) dit lui-même par quelles
// adresses on le joint (report.Container.Addresses : celles des nœuds, du répartiteur, les
// externalIPs). Sans aucune publique parmi elles, ni Ingress qui le publie aussi, son exposition
// n'est qu'à vérifier : geste « Vérifier » qui nomme ces adresses. Ses failles perdent le bonus
// d'exposition (ExposurePrivatePod, issue 36) seulement si la machine du nœud est connue sans
// cloud à NAT 1:1 (sa cible hôte dit ses adresses, donc la détection du cloud a tourné). Avec le
// chart seul, rien ne dit que la VM n'a pas d'adresse publique 1:1 (k3s sur AWS pose un
// providerID k3s://) : ExposurePrivate, le bonus reste, comme pour les ports publiés par Docker
// sur une machine privée, et la décision « pas exposée » le retire. Ses adresses l'emportent sur
// celles de la machine qui porte le cluster.
//
// Enfin la décision « cette cible n'est pas exposée » (exposure_decision.go) retire le bonus
// tant que l'exposition reste celle du jour de la décision.

// Étiquettes d'exposition.
const (
	LabelInternal = "exposition:interne"
	LabelInternet = "exposition:internet"
)

// Exposition d'une cible (Target.Exposure).
const (
	ExposureInternal = "internal" // déclarée interne : rien n'est exposé
	ExposureInternet = "internet" // déclarée joignable d'Internet : l'adresse d'écoute fait foi
	ExposurePrivate  = "private"  // constaté : aucune adresse publique sur la machine, hors cloud à NAT 1:1
	// ExposurePrivatePod : constaté, pod publié par Kubernetes seulement sur des adresses privées.
	ExposurePrivatePod = "private_pod"
)

// ExposureLabel : le libellé d'une exposition.
func ExposureLabel(e string) string {
	switch e {
	case ExposureInternal:
		return "interne (déclarée)"
	case ExposureInternet:
		return "Internet (déclarée)"
	case ExposurePrivate:
		return "à vérifier : aucune adresse publique (services de la machine seulement)"
	case ExposurePrivatePod:
		return "à vérifier : publié par Kubernetes sur des adresses privées seulement"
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
	cloud := map[string]bool{}      // machine → sur un cloud à NAT 1:1
	addrs := map[string][]string{}  // machine → ses adresses ; nil : machine inconnue ou ancienne
	for i := range in.targets {
		t := &in.targets[i]
		t.Folder, t.Labels = in.fleet.place(&t.Target, in.settings[t.ID])
		if t.Kind == KindHost {
			declared[t.Node] = declaredExposure(t.Labels)
			private[t.Node] = t.Cloud == "" && len(t.Addresses) > 0 && !services.HasPublicAddr(t.Addresses)
			cloud[t.Node], addrs[t.Node] = t.Cloud != "", t.Addresses
		}
	}
	for i := range in.targets {
		t := &in.targets[i]
		hs := in.services[t.ID]
		t.Exposure = exposureOf(t, declared[t.Node], private[t.Node], cloud[t.Node], len(addrs[t.Node]) > 0)
		applyExposure(t, hs)
		t.adminOff = !t.adminServed()
		admin := in.hostListen[t.ID].admin
		t.Exposable = exposable(&t.TargetSummary, hs, admin)
		if d, ok := in.notExposed[t.ID]; ok {
			applyExposureDecision(t, hs, admin, addrs[t.Node], d)
		}
		t.Exposed, t.ExposureUnsure = t.exposedFlag, t.exposureUnsure()
	}
}

// exposureOf : l'exposition d'une cible, selon sa déclaration, celle de sa machine, ses propres
// adresses (pod publié) et celles de sa machine (private : aucune publique, hors cloud ; known :
// la machine dit ses adresses et son cloud).
func exposureOf(t *targetRow, machine string, private, cloud, known bool) string {
	if e := cmp.Or(declaredExposure(t.Labels), machine); e != "" {
		return e
	}
	switch {
	case podAddressed(&t.TargetSummary) && !cloud:
		switch {
		case services.HasPublicAddr(t.Addresses):
		case known:
			return ExposurePrivatePod
		default: // cloud inconnu : à vérifier, bonus gardé
			return ExposurePrivate
		}
	case private:
		return ExposurePrivate
	}
	return ""
}

// podAddressed : un conteneur qui dit par quelles adresses ses ports publiés se joignent (pod
// publié par Kubernetes), sans Ingress, route ni domaine Coolify qui le publient aussi.
func podAddressed(t *TargetSummary) bool {
	return t.Kind == KindContainer && len(t.Addresses) > 0 && t.CoolifyFQDN == "" &&
		!slices.ContainsFunc(t.PublicPorts, httpPublished)
}

// httpPublished : la publication ne sert que du HTTP à travers un contrôleur (Ingress, HTTPRoute ou
// GRPCRoute d'une Gateway, IngressRoute de Traefik ; voir kube/gateway.go). Une TCPRoute ou une TLSRoute
// ouvre le port du service lui-même, comme un NodePort.
func httpPublished(port string) bool {
	return slices.ContainsFunc([]string{"(Ingress ", "(IngressRoute ", "(HTTPRoute ", "(GRPCRoute "}, func(kind string) bool { return strings.Contains(port, kind) })
}

// applyExposure : ce que l'exposition décidée change à la cible et à ses services. La
// déclaration interne retire l'exposition ; sans adresse publique, les services publics sont
// marqués à vérifier : le geste de leur base, et leurs failles sans bonus d'exposition.
func applyExposure(t *targetRow, hs []HostService) {
	switch t.Exposure {
	case ExposureInternal:
		t.exposedFlag = false
		for j := range hs {
			hs[j].Public = false
		}
	case ExposurePrivate:
		for j := range hs {
			hs[j].Unsure = hs[j].Public
		}
	case ExposurePrivatePod:
		t.exposedFlag = false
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
			addrs += " et " + pluralFr(n-len(shown), "1 autre", strconv.Itoa(n-len(shown))+" autres")
		}
		addrs += ")"
	}
	pod := podAddressed(t)
	seen = "Constaté : " + seen + ", mais des adresses de la machine " + addrs + ". " +
		"Elle n'est joignable d'Internet que si un port lui est redirigé : box ou routeur, adresse publique 1:1 d'un hébergeur (AWS, GCP…), qui n'apparaît pas sur la machine."
	declare := "Réseau privé : le déclarer par l'étiquette " + LabelInternal + " sur la machine (réglage « Étiquettes : règles », « " + LabelInternal + "=node:" + t.Node + " » couvre aussi ses conteneurs) ; ce geste disparaît. " +
		"Joignable d'Internet : l'étiquette " + LabelInternet + " ramène le geste urgent « Fermer », avec sa commande."
	if pod {
		seen = "Constaté : " + seen + ", mais des adresses des nœuds et du répartiteur qui le publient, " + addrs + ". " +
			"Le Service n'est joignable d'Internet que si un port y est redirigé : NAT du pont (Incus, libvirt), box ou routeur, adresse publique 1:1 d'un hébergeur."
		declare = "Pas joignable d'Internet : le dire par la décision « Pas exposée » (faux positif sur ce geste, ou sur la cible), gardée dans l'historique ; elle tombe d'elle-même si un port s'ajoute ou qu'une adresse publique apparaît. " +
			"Joignable d'Internet : l'étiquette " + LabelInternet + " sur la cible ramène le geste urgent « Fermer »."
	}
	return []string{
		seen,
		"Vérifier depuis une machine hors de ce réseau : « nc -zv <adresse publique> " + ports[0] + " » doit échouer.",
		declare,
		"Même sur un réseau privé, toute machine du réseau la joint : si seules quelques-unes en ont besoin, la lier à l'adresse privée ou n'ouvrir le port qu'à elles par le pare-feu.",
	}, ""
}
