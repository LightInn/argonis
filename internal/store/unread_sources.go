package store

import (
	"path"
	"strconv"
	"strings"

	"github.com/LightInn/argonis/internal/report"
)

// Les sources non lues : une source entière qui ne répond pas (API Kubernetes refusée, socket
// Docker ou Incus absent, jeton Coolify révoqué) ne produit aucune cible, donc aucune cible non
// lue. Le relevé par source (scan_sources) la nomme : elle devient un geste ActUnread à elle
// seule, avec sa cause et la commande qui la rétablit. Une source lue en entier ne dit rien.

// CauseSource : la cause d'un geste ActUnread qui porte sur une source entière (ActionUnread.Source).
const CauseSource = "source"

// Missing : la source n'a pas été lue en entier à la dernière analyse (en échec, des
// instances dont les paquets n'ont pas pu être lus, ou présente mais coupée par la
// configuration). Coolify coupé n'en est pas : les conteneurs sont lus, sans leurs projets.
func (s ScanSource) Missing() bool {
	return s.Failing() || s.Unread > 0 || (s.Off && s.Kind != report.SourceCoolify)
}

// UnreadSources compte les sources qui n'ont pas été lues en entier : tant qu'il y en a, le
// verdict de l'Aperçu ne vaut que pour ce qui a été lu.
func (o Overview) UnreadSources() int {
	return len(o.MissingSources())
}

// MissingSources : les sources qui n'ont pas été lues en entier.
func (o Overview) MissingSources() []ScanSource {
	var out []ScanSource
	for _, s := range o.Sources {
		if s.Missing() {
			out = append(out, s)
		}
	}
	return out
}

// sourcesOf : les sources que lit la machine de la cible t, quand t est son hôte.
func sourcesOf(all []ScanSource, t TargetSummary) []ScanSource {
	if t.Kind != KindHost {
		return nil
	}
	var out []ScanSource
	for _, s := range all {
		if s.Reporter == t.Node {
			out = append(out, s)
		}
	}
	return out
}

// unreadSourceActions ajoute un geste par source qui n'a pas été lue en entier.
func unreadSourceActions(acc map[string]*actAcc, sn *snapshot) {
	for i := range sn.sources {
		src := sn.sources[i]
		if !src.Missing() && !src.Off {
			continue
		}
		key := ActUnread + "|source|" + src.Reporter + "|" + src.Kind + "|" + src.Name
		acc[key] = &actAcc{
			a: Action{
				ID: key, Kind: ActUnread, Project: src.Reporter,
				Unread: &ActionUnread{Cause: CauseSource, Node: src.Reporter, Error: src.Error, Source: &src},
			},
			vulns: map[string]bool{}, targets: map[string]bool{}, via: map[string]int{}, ecos: map[string]bool{},
			pkgs: map[string]bool{}, managers: map[string]bool{},
		}
	}
}

// sourceTitle : « Kubernetes du cluster prod non lu depuis 2 analyses : 403 sur /api/v1/pods ».
func sourceTitle(s *ScanSource) string {
	if s.Off {
		return offTitle(s)
	}
	if !s.Failing() {
		return s.Label() + " : " + strconv.Itoa(s.Unread) + " " + pluralFr(s.Unread, "instance", "instances") + " sans agent, " +
			pluralFr(s.Unread, "ses paquets ne sont pas lus", "leurs paquets ne sont pas lus")
	}
	when := "à la dernière analyse"
	if s.Failures > 1 {
		when = "depuis " + strconv.Itoa(s.Failures) + " analyses"
	}
	return s.Label() + " non lu " + when + " : " + s.Cause()
}

// sourceSteps : le titre, les étapes et la commande du geste d'une source non lue.
func sourceSteps(a *Action) ([]string, string) {
	s := a.Unread.Source
	a.Title = sourceTitle(s)
	if s.Off {
		how, cmd := offHow(s)
		return how, cmd
	}
	how, cmd := sourceHow(s)
	steps := make([]string, 0, len(how)+3)
	steps = append(steps, "Rien de ce que lit cette source n'a d'inventaire à jour : ses failles sont inconnues, pas absentes.")
	steps = append(steps, how...)
	if s.Error != "" {
		steps = append(steps, "Message relevé : "+shortError(s.Error))
	}
	return append(steps, "La source est relue à l'analyse suivante (ou tout de suite : Analyser maintenant)."), cmd
}

// sourceHow : la marche à suivre et la commande, selon la source et sa cause.
func sourceHow(s *ScanSource) ([]string, string) {
	switch s.Kind {
	case report.SourceKube:
		return kubeSourceHow(s)
	case report.SourceDocker:
		return []string{
			"Le collecteur de " + s.Reporter + " n'a pas pu lister les conteneurs : Docker arrêté, socket déplacé (DOCKER_HOST) ou refusé.",
			"Tant que la liste manque, les conteneurs connus sont gardés tels quels, sans nouvelles images lues.",
		}, "sudo systemctl status docker ; sudo docker ps"
	case report.SourceCoolify:
		return []string{
			"Argonis ne lit plus Coolify : les conteneurs restent analysés, mais sans leurs projets, domaines ni dépôts.",
			"Un jeton refusé se recrée dans Coolify (Keys & Tokens, droit read) puis se colle dans Réglages › Coolify ; une adresse injoignable se corrige au même endroit.",
		}, ""
	case report.SourceIncus, report.SourceProxmox, report.SourceMachines:
		return machineSourceHow(s)
	}
	return []string{
		"Le secondaire " + s.Reporter + " n'a pas pu lister ses conteneurs (version antérieure : le moteur en cause n'est pas précisé).",
		"Le mettre à jour donne la cause exacte au prochain envoi.",
	}, "sudo journalctl -u argonis-secondary --since -1d -g 'conteneurs'"
}

// kubeSourceHow : l'API Kubernetes ne répond pas, ou refuse. Ce qu'il faut vérifier dépend de
// l'identité d'Argonis : le compte de service du chart (Kubeconfig vide), ou le kubeconfig d'un
// nœud, lu par Argonis installé dessus (ou dans l'instance Incus qui porte le cluster).
func kubeSourceHow(s *ScanSource) ([]string, string) {
	c := s.Cause()
	denied := strings.HasPrefix(c, "403 ") || strings.HasPrefix(c, "401 ")
	if s.Kubeconfig != "" {
		return nodeKubeHow(s, denied)
	}
	if denied {
		return []string{
			"L'API du cluster refuse le compte de service d'Argonis : le ClusterRole en lecture seule du chart a été retiré ou modifié, ou le jeton a été révoqué.",
			"Réappliquer le chart à sa version installée (colonne CHART de helm list : argonis-<version>) remet le ClusterRole et son lien sans mettre Argonis à jour ; adapter le nom de la release et l'espace de noms s'ils ne sont pas « argonis ».",
			"Vérifier ensuite que le compte de service (nommé comme la release) peut lister les pods.",
		}, "helm list -n argonis\nhelm upgrade argonis oci://ghcr.io/lightinn/charts/argonis -n argonis --reuse-values --version <version installée>\nkubectl auth can-i list pods -A --as=system:serviceaccount:argonis:argonis"
	}
	return []string{
		"Le pod d'Argonis n'a pas joint l'API du cluster : plan de contrôle indisponible, ou réseau du pod fermé (NetworkPolicy).",
		"Tant que la liste manque, les pods connus sont gardés tels quels, sans nouvelles images lues.",
	}, "kubectl get --raw /readyz\nkubectl -n argonis logs deploy/argonis --since=1h"
}

// nodeKubeHow : Argonis lit le cluster avec le kubeconfig d'un nœud. Pas de chart ici : la
// cause est le fichier, ses droits, ou le service de la distribution.
func nodeKubeHow(s *ScanSource, denied bool) ([]string, string) {
	kubectl := kubectlFor(s.Kubeconfig)
	where := "sur " + s.Reporter
	if denied {
		steps := []string{
			"L'API du cluster refuse les identifiants qu'Argonis lit dans " + s.Kubeconfig + " " + where + " : certificat expiré ou renouvelé, jeton changé, ou droits retirés à cet utilisateur.",
			"Le kubeconfig de l'administrateur (serveur) lit tout le cluster ; celui du kubelet (agent) ne lit que les pods de son nœud, avec les droits du nœud.",
			"Vérifier que ce fichier permet de lister les pods ; s'il a été remplacé, redémarrer le collecteur pour qu'il le relise.",
		}
		if kubeletIdentity(s.Kubeconfig) && s.Node != "" {
			// L'autorisation Node ne laisse le kubelet lister que les pods de son nœud (depuis
			// Kubernetes 1.32) : auth can-i list pods -A répondrait « no » sur un agent sain.
			return steps, "sudo " + kubectl + " get pods -A --field-selector spec.nodeName=" + s.Node + " -o name | head -3"
		}
		return steps, "sudo " + kubectl + " auth can-i list pods -A"
	}
	return []string{
		"Le collecteur n'a pas joint l'API du cluster avec " + s.Kubeconfig + " " + where + " : distribution arrêtée, ou adresse du kubeconfig injoignable.",
		"Tant que la liste manque, les pods connus sont gardés tels quels, sans nouvelles images lues.",
	}, "sudo " + kubectl + " get --raw /readyz"
}

// kubeletIdentity : le kubeconfig est celui du kubelet d'un nœud agent (kubelet.kubeconfig de
// k3s et RKE2, kubelet.conf de k0s et kubeadm, kubelet.config de MicroK8s).
func kubeletIdentity(kubeconfig string) bool {
	return strings.Contains(path.Base(kubeconfig), "kubelet")
}

// kubectlFor : la commande kubectl de la distribution du kubeconfig (sur RKE2, kubectl n'est
// pas dans le PATH ; k3s et k0s l'embarquent).
func kubectlFor(kubeconfig string) string {
	cmd := "kubectl"
	switch {
	case strings.HasPrefix(kubeconfig, "/etc/rancher/k3s/"), strings.HasPrefix(kubeconfig, "/var/lib/rancher/k3s/"):
		cmd = "k3s kubectl"
	case strings.HasPrefix(kubeconfig, "/etc/rancher/rke2/"), strings.HasPrefix(kubeconfig, "/var/lib/rancher/rke2/"):
		cmd = "/var/lib/rancher/rke2/bin/kubectl"
	case strings.HasPrefix(kubeconfig, "/var/lib/k0s/"):
		cmd = "k0s kubectl"
	case strings.HasPrefix(kubeconfig, "/var/snap/microk8s/"):
		cmd = "microk8s kubectl"
	}
	return cmd + " --kubeconfig " + kubeconfig
}

// machineSourceHow : Incus ou Proxmox injoignable, ou des machines virtuelles sans agent.
func machineSourceHow(s *ScanSource) ([]string, string) {
	switch s.Kind {
	case report.SourceProxmox:
		if s.Failing() {
			return []string{"Le collecteur n'a pas pu lister les conteneurs de Proxmox : ils gardent leur dernier inventaire."}, "sudo pct list"
		}
		return []string{"Des conteneurs de Proxmox listés n'ont pas pu être lus ; le journal du collecteur dit lesquels."}, "sudo journalctl -u argonis-collector --since -1d -g 'Proxmox'"
	case report.SourceMachines:
		return []string{"Le collecteur n'a pas pu lire ces machines ; son journal dit pourquoi."}, "sudo journalctl -u argonis-collector --since -1d"
	}
	if s.Failing() {
		return []string{
			"Le collecteur n'a pas pu lister les instances d'Incus : socket absent (ARGONIS_INCUS_SOCKET) ou Incus arrêté.",
			"Les instances connues gardent leur dernier inventaire.",
		}, "sudo incus list"
	}
	return []string{
		"Les paquets d'une machine virtuelle se lisent par son agent Incus : sans agent démarré dans la VM, ils restent inconnus.",
		"Dans chaque VM : installer et démarrer incus-agent (images Incus : déjà présent ; autres : paquet incus-agent, ou disque agent:config).",
	}, "incus list type=virtual-machine -c ns4"
}

// Sources présentes que la configuration coupe (report.Source.Off) : Docker, nœud Kubernetes ou
// Incus installés après Argonis quand l'installation les avait écartés (ARGONIS_DOCKER=false,
// posé par un assistant plus ancien quand Docker manquait), Coolify sans jeton.

// offTitle : « Docker tourne sur srv1 mais n'est pas lu (21 conteneurs) ».
func offTitle(s *ScanSource) string {
	on := " tourne sur " + s.Reporter
	switch s.Kind {
	case report.SourceDocker:
		t := "Docker" + on + " mais n'est pas lu"
		if s.Items > 0 {
			t += " (" + strconv.Itoa(s.Items) + " " + pluralFr(s.Items, "conteneur", "conteneurs") + ")"
		}
		return t
	case report.SourceKube:
		return "Kubernetes" + on + " mais ses pods ne sont pas lus"
	case report.SourceIncus:
		return "Incus" + on + " mais ses instances ne sont pas lues"
	case report.SourceCoolify:
		return "Coolify" + on + " mais n'est pas relié à Argonis"
	}
	return s.Label() + " : présent, non lu"
}

// offVars : la variable qui coupe chaque source, et sa valeur qui la lit quand elle est là.
var offVars = map[string]string{
	report.SourceDocker: "ARGONIS_DOCKER",
	report.SourceKube:   "ARGONIS_K3S",
	report.SourceIncus:  "ARGONIS_INCUS",
}

// offValues : les écritures de « faux » qu'Argonis accepte (strconv.ParseBool), pour le motif de sed.
const offValues = "(false|False|FALSE|0|f|F)"

// offHow : les étapes et la commande qui rallument la source. La commande ne change que la
// ligne « VARIABLE=false » des fichiers d'Argonis (jamais une autre valeur), puis redémarre
// le service, qui lance aussitôt une analyse (sources changées).
func offHow(s *ScanSource) ([]string, string) {
	if s.Kind == report.SourceCoolify {
		return []string{
			"Les conteneurs de Coolify sont analysés, mais sans leurs projets, domaines ni dépôts : les gestes ne disent pas quel projet redéployer.",
			"Dans Coolify : Keys & Tokens, créer un jeton avec le droit read ; puis dans Argonis : Réglages › Connecteurs › Coolify, l'adresse (http://127.0.0.1:8000 sur cette machine) et le jeton.",
			"Si c'est voulu, écarter ce geste.",
		}, ""
	}
	v := offVars[s.Kind]
	what := map[string]string{
		report.SourceDocker: "ses conteneurs n'ont pas été analysés",
		report.SourceKube:   "les pods de ce nœud n'ont pas été analysés",
		report.SourceIncus:  "ses instances n'ont pas été analysées",
	}[s.Kind]
	unit := "argonis-collector"
	if s.Secondary {
		unit = "argonis-secondary"
	}
	steps := []string{
		v + "=false coupe cette source sur " + s.Reporter + " : " + what + ", leurs failles sont inconnues, pas absentes.",
		"Cette valeur vient souvent de l'installation, quand la source n'était pas encore là. En auto, elle est lue tant qu'elle est présente, sans erreur si elle disparaît.",
		"La commande ne change que la ligne " + v + "=false (ou 0) des fichiers de /etc/argonis, puis redémarre " + unit + ", qui lance aussitôt une analyse.",
		"Si c'est voulu (source hors du périmètre), écarter ce geste.",
	}
	if s.Kind == report.SourceKube {
		steps[1] = "Cette valeur se pose quand un autre Argonis lit tout le cluster (chart) : ce n'est pas le cas ici. En auto, le nœud lit ses pods et les laisse au chart s'il est installé un jour."
	}
	return steps, "sudo sed -i -E 's/^" + v + "=" + offValues + "$/" + v + "=auto/' /etc/argonis/*.env\nsudo systemctl restart " + unit
}
