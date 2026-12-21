package store

import (
	"slices"
	"strconv"
	"strings"

	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/services"
)

// Réglages dangereux des bases (services.ReadConfig), lus dans leurs fichiers sans rien exécuter
// ni se connecter. Une base ouverte sur Internet les porte dans son geste « Fermer … » (plus
// urgent encore) ; sinon, ils font un geste « Protéger … ».

// ActHarden : réglage dangereux d'une base qui n'est pas ouverte sur Internet.
const ActHarden = "harden"

// ServiceRisk : un réglage dangereux constaté, où il est écrit, et comment le corriger.
type ServiceRisk struct {
	Code  string // services.Risk*
	Label string // « sans mot de passe »
	Text  string // ce que le réglage permet
	Fix   string // comment le corriger
	File  string // "" : ligne de commande du processus
	Line  int    // 0 : réglage absent du fichier (sa valeur par défaut)
	Basis string // relevance.Detected : lu dans le fichier
}

// Where : où le réglage a été lu, en clair.
func (r ServiceRisk) Where() string {
	switch {
	case r.File == "":
		return "ligne de commande du processus"
	case r.Line == 0:
		return r.File + ", réglage absent"
	}
	return r.File + ", ligne " + strconv.Itoa(r.Line)
}

// Risks : les réglages dangereux du service, dans l'ordre du fichier.
func (h HostService) Risks() []ServiceRisk {
	if h.Config == nil {
		return nil
	}
	out := make([]ServiceRisk, 0, len(h.Config.Risks))
	for _, l := range h.Config.Risks {
		r := ServiceRisk{Code: l.Code, File: l.File, Line: l.Line, Basis: relevance.Detected}
		switch l.Code {
		case services.RiskNoPassword:
			r.Label = "sans mot de passe"
			r.Text = h.Label + " n'exige aucun mot de passe (ni requirepass ni ACL) et son mode protégé est coupé : quiconque le joint lit, écrit, et peut prendre la machine."
			r.Fix = "Remettre protected-mode yes (le service ne répond plus qu'en local), puis définir un mot de passe (requirepass ou ACL) avant de le rouvrir."
		case services.RiskNoAuth:
			r.Label = "sans authentification"
			r.Text, r.Fix = noAuthText(h)
		case services.RiskTrustRemote:
			r.Label = "trust pour le réseau"
			r.Text = "pg_hba.conf accepte sans mot de passe (trust) des connexions venues du réseau : on s'y connecte sous n'importe quel rôle, superutilisateur compris."
			r.Fix = "D'abord, lister les rôles qui entrent sans mot de passe (sudo -u postgres psql -c \"SELECT rolname FROM pg_authid WHERE rolcanlogin AND rolpassword IS NULL\") et leur en donner un (\\password) : " +
				"sinon leurs applications seront refusées. Ensuite seulement, remplacer trust par scram-sha-256 sur cette ligne et recharger (SELECT pg_reload_conf())."
		case services.RiskSkipGrants:
			r.Label = "skip-grant-tables"
			r.Text = h.Label + " tourne avec skip-grant-tables : aucun droit n'est appliqué, tout compte entre sans mot de passe avec tous les privilèges."
			r.Fix = "Retirer skip-grant-tables, puis redémarrer."
		default:
			continue
		}
		out = append(out, r)
	}
	return out
}

// noAuthText : ce que permet une base sans authentification, et comment la corriger, selon le produit.
func noAuthText(h HostService) (text, fix string) {
	switch h.Name {
	case svcElastic:
		where := "xpack.security.enabled vaut false"
		if h.Config != nil && slices.ContainsFunc(h.Config.Risks, func(l report.ConfigLine) bool { return l.Code == services.RiskNoAuth && l.File != "" && l.Line == 0 }) {
			where = "xpack.security.enabled n'est pas réglé, et avant la version 8 la sécurité est coupée par défaut (licence gratuite ou d'essai)"
		}
		return h.Label + " n'exige aucune authentification (" + where + ") : quiconque le joint lit, modifie et efface tous les index.",
			elasticFix(h)
	case svcOpenSearch:
		return h.Label + " n'exige aucune authentification (plugins.security.disabled vaut true) : quiconque le joint lit, modifie et efface tous les index.",
			"Retirer plugins.security.disabled: true d'opensearch.yml, configurer le plugin de sécurité (certificats, comptes, securityadmin.sh), puis redémarrer."
	}
	return h.Label + " n'exige aucune authentification (security.authorization n'est pas « enabled ») : quiconque le joint lit et efface toutes les bases.",
		"Créer un administrateur (mongosh, db.createUser), puis régler security.authorization: enabled et redémarrer."
}

// Activer la sécurité d'Elasticsearch. En 7.x avec la licence gratuite, un nœud qui écoute hors
// de 127.0.0.1 (mode production, donc toute base exposée) refuse de démarrer quand la sécurité
// est active sans TLS de transport : la consigne de la 8 arrêterait la base.
const (
	elasticFix8 = "Régler xpack.security.enabled: true dans elasticsearch.yml, redémarrer, puis donner un mot de passe au compte elastic (elasticsearch-reset-password -u elastic) et aux applications qui s'y connectent."
	elasticFix7 = "En 7.x, un nœud qui écoute hors de 127.0.0.1 refuse de démarrer avec la sécurité active sans TLS de transport : dans un cluster, créer les certificats (elasticsearch-certutil) et régler xpack.security.transport.ssl.* sur chaque nœud ; sur un nœud seul, régler discovery.type: single-node à la place. Ensuite régler xpack.security.enabled: true, redémarrer, lancer elasticsearch-setup-passwords pour les comptes intégrés, et donner les mots de passe aux applications qui s'y connectent."
)

// elasticFix : la consigne selon la version (inconnue : les deux).
func elasticFix(h HostService) string {
	fix := elasticFix8
	if major, err := strconv.Atoi(strings.SplitN(h.Version, ".", 2)[0]); err != nil || h.Version == "" {
		fix += " Si c'est une 7.x : " + elasticFix7
	} else if major < 8 {
		fix = elasticFix7
	}
	if h.Public {
		fix = "Fermer d'abord le port. " + fix
	}
	return fix
}

// riskSteps : un réglage dangereux par étape, avec où il est écrit et comment le corriger.
func riskSteps(rs []ServiceRisk) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, "Constaté dans la configuration ("+r.Where()+") : "+r.Text+" "+r.Fix)
	}
	return out
}

// riskLabels : « sans mot de passe, skip-grant-tables ».
func riskLabels(rs []ServiceRisk) string {
	var out []string
	for _, r := range rs {
		if !containsString(out, r.Label) {
			out = append(out, r.Label)
		}
	}
	return strings.Join(out, ", ")
}

func containsString(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// Priorités des gestes « Protéger » : haute, pas urgente (la base n'est pas ouverte sur Internet).
const (
	prioHarden     = 55
	prioSkipGrants = 65 // tout compte local devient administrateur de la base
	prioRiskOpen   = 100
)

// hardenActions ajoute un geste par base dont la configuration porte un réglage dangereux,
// quand elle n'est pas déjà ouverte sur Internet (son geste « Fermer » le dit alors).
func hardenActions(acc map[string]*actAcc, sn *snapshot) {
	for i := range sn.targets {
		t := &sn.targets[i]
		hs := sn.services[t.ID]
		for j := range hs {
			h := &hs[j]
			if (openDB(h) && !h.Unsure) || len(h.Risks()) == 0 { // ouverte : ses réglages vont dans « Fermer »
				continue
			}
			k := ActHarden + "|" + t.ID + "|" + h.Name + "|" + h.Package
			acc[k] = &actAcc{
				a: Action{
					ID: k, Kind: ActHarden, Project: t.Node, Ecosystem: h.Ecosystem, Deploy: t.Deploy,
					Targets: []ActionTarget{{ID: t.ID, Name: t.Name, Node: t.Node}},
				},
				vulns: map[string]bool{}, targets: map[string]bool{t.ID: true}, via: map[string]int{}, ecos: map[string]bool{h.Ecosystem: true},
				pkgs: map[string]bool{}, managers: map[string]bool{}, svc: h,
			}
		}
	}
}

// dbSteps : les gestes propres aux bases (fermer à Internet, protéger).
func dbSteps(a *Action, x *actAcc) ([]string, string) {
	if a.Kind == ActExpose {
		return exposeSteps(a, x)
	}
	return hardenSteps(a, x)
}

// hardenSteps : titre, réglages constatés, commande quand elle est sûre.
func hardenSteps(a *Action, x *actAcc) ([]string, string) {
	h := x.svc
	if h == nil {
		return nil, ""
	}
	rs := h.Risks()
	where := ""
	if len(a.Targets) > 0 {
		where = " sur " + a.Targets[0].Name
	}
	a.Title = "Protéger " + h.Label + where + " (" + riskLabels(rs) + ")"
	a.Service = actionService(h, rs)
	a.Priority = max(a.Priority, prioHarden)
	for _, r := range rs {
		if r.Code == services.RiskSkipGrants {
			a.Priority = max(a.Priority, prioSkipGrants)
		}
	}
	steps := riskSteps(rs)
	if r := hardenReach(h); r != "" {
		steps = append(steps, r)
	}
	a.Verify = fixCheck(h, rs) // lecture seule : utile même sans commande
	return steps, fixCommand(h, rs, a.Deploy)
}

// hardenReach : ce que le geste « Protéger » dit de l'exposition de la base. « Pas ouvert sur
// Internet » seulement quand les processus ont été lus : sans eux (état inconnu, instance lue
// de l'extérieur), l'exposition est inconnue, pas absente. Rien quand il est ouvert : son
// geste « Fermer » le dit.
func hardenReach(h *HostService) string {
	const fix = "ce réglage reste à corriger, une application de la machine ou du réseau local peut l'exploiter, et il suffira d'ouvrir le port pour l'exposer."
	switch {
	case h.Reach() == ReachInternet:
		return ""
	case h.Reach() == ReachCheck:
		return h.Label + " écoute sur toutes les interfaces d'une machine sans adresse publique : tout le réseau local le joint, et Internet aussi si un port lui est redirigé. Ce réglage reste à corriger, avant de vérifier l'exposition."
	case h.Reach() == ReachLocal || h.State == services.StateRunning:
		return h.Label + " n'est pas ouvert sur Internet : " + fix
	case h.State == services.StateStopped:
		return h.Label + " est arrêté : ce réglage reste à corriger, il s'appliquera dès son redémarrage, et il suffira d'ouvrir le port pour l'exposer."
	}
	return "Argonis n'a pas pu lire si " + h.Label + " tourne ni où il écoute : son exposition est inconnue, vérifiez-la sur la machine (ss -tlnp). Ce réglage reste à corriger dans tous les cas."
}

// actionService : le service d'un geste de base, avec ses réglages dangereux.
func actionService(h *HostService, rs []ServiceRisk) *ActionService {
	return &ActionService{
		Name: h.Name, Label: h.Label, Version: h.Version, Branch: h.Branch, Latest: h.Latest, EOL: h.EOL, Ended: h.Ended,
		Vendor: h.Vendor, Public: h.Public, Reach: h.Reach(), State: h.State, Ports: h.Ports(), Unpackaged: h.Package == "", Exe: h.Exe, VersionFrom: h.VersionFrom,
		Risks: rs,
	}
}

// fixCommand : la commande qui corrige les réglages lus dans un fichier, chaque ligne gardée
// par son motif (rien ne change si le fichier a changé depuis l'inventaire). Pas de commande
// pour MongoDB (créer d'abord un administrateur), pour trust dans pg_hba.conf (donner d'abord
// un mot de passe aux rôles, ce qu'Argonis ne peut vérifier sans se connecter), ni pour un
// réglage de la ligne de commande.
func fixCommand(h *HostService, rs []ServiceRisk, d *report.Deploy) string {
	if d != nil && (d.Runtime == report.RuntimeIncusHost || d.Runtime == report.RuntimeProxmox) {
		return ""
	}
	byFile := map[string][]string{}
	var files []string
	for _, r := range rs {
		e := sedEdit(r)
		if e == "" {
			return ""
		}
		if _, ok := byFile[r.File]; !ok {
			files = append(files, r.File)
		}
		byFile[r.File] = append(byFile[r.File], "-e '"+e+"'")
	}
	parts := make([]string, 0, len(files)+1)
	for _, f := range files {
		parts = append(parts, "sudo sed -i -E "+strings.Join(byFile[f], " ")+" "+f)
	}
	switch h.Name {
	case svcRedis, svcValkey:
		// À chaud : un redémarrage viderait un cache sans persistance.
		parts = append(parts, redisCLI(h)+" CONFIG SET protected-mode yes")
	default:
		unit := unitOf(h)
		if unit == "" {
			return ""
		}
		parts = append(parts, "sudo systemctl restart "+unit)
	}
	return strings.Join(parts, " && ")
}

// sedEdit : l'expression sed qui corrige un réglage à sa ligne ("" : rien de sûr à faire).
func sedEdit(r ServiceRisk) string {
	if r.File == "" || r.Line == 0 || !services.ValidExe(r.File) {
		return ""
	}
	n := strconv.Itoa(r.Line)
	switch r.Code {
	case services.RiskNoPassword:
		return n + "s/^([[:space:]]*protected-mode[[:space:]]+)no/\\1yes/"
	case services.RiskSkipGrants:
		return n + "{/skip[-_]grant[-_]tables/d}"
	}
	return "" // trust_remote : voir fixCommand
}

// redisCLI : le client de Redis ou de Valkey, sur le port du service.
func redisCLI(h *HostService) string {
	cli := h.Name + "-cli"
	if ps := h.Ports(); len(ps) > 0 && ps[0] != "6379" {
		cli += " -p " + ps[0]
	}
	return cli
}

// fixCheck : vérifier après coup que le réglage a disparu du fichier.
func fixCheck(h *HostService, rs []ServiceRisk) string {
	r := rs[0]
	switch r.Code {
	case services.RiskNoPassword:
		return "grep -nE '^[[:space:]]*(protected-mode|requirepass)' " + r.File
	case services.RiskSkipGrants:
		return "grep -nE 'skip[-_]grant[-_]tables' " + r.File + " ; sudo mysql -NBe \"SELECT @@skip_grant_tables\""
	case services.RiskTrustRemote:
		return "sudo -u postgres psql -c \"SELECT line_number, address, auth_method FROM pg_hba_file_rules WHERE auth_method = 'trust'\""
	case services.RiskNoAuth:
		if h.Name == svcElastic || h.Name == svcOpenSearch {
			// Sans identifiants, la sécurité active répond 401 (en HTTPS dès qu'elle l'est).
			u := "://" + searchAddr(h) + "/"
			return "curl -sk -o /dev/null -w '%{http_code}\\n' https" + u + " || curl -s -o /dev/null -w '%{http_code}\\n' http" + u + " # 401 attendu"
		}
	}
	return versionCheck(h)
}
