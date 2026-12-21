// Package where dit où tourne Argonis : en service systemd sur une machine, dans un conteneur
// (docker run de l'image), ou dans un pod (chart Helm). C'est décidé une fois, au démarrage
// (Detect), et chaque conseil qui en dépend passe par ici : la commande d'administration
// (sudo argonis… ou kubectl exec… -- argonis…), le redémarrage, la mise à jour. Un conseil
// d'hôte (sudo, systemctl, /etc/argonis, tunnel SSH) n'a pas de sens dans un pod, où il faut
// le traduire en helm et kubectl.
package where

import (
	"os"
	"strings"

	"github.com/LightInn/argonis/internal/shell"
)

// Kind : la sorte d'endroit.
type Kind string

const (
	// Host : un service systemd sur la machine (install.sh, argonis setup). Valeur zéro.
	Host Kind = ""
	// Container : un conteneur lancé à la main (docker run, podman) de l'image d'Argonis.
	Container Kind = "conteneur"
	// Pod : un pod d'un cluster Kubernetes (chart Helm, Flux).
	Pod Kind = "pod"
)

// Place : où tourne Argonis, et ce qu'il faut pour l'y atteindre.
type Place struct {
	Kind Kind
	// Namespace et Release (pod) : l'espace de noms et le Deployment du chart (le nom de la
	// release Helm), pour kubectl exec et helm upgrade.
	Namespace string
	Release   string
}

// Chart : le chart publié, pour helm upgrade.
const Chart = "oci://ghcr.io/lightinn/charts/argonis"

// Detect : où tourne ce processus. Un pod se reconnaît à KUBERNETES_SERVICE_HOST, que
// Kubernetes pose dans chaque conteneur ; un conteneur, à /.dockerenv ou /run/.containerenv.
func Detect() Place {
	return detect(os.Getenv, fileExists, readFile, os.Hostname)
}

func detect(getenv func(string) string, exists func(string) bool, read func(string) string, hostname func() (string, error)) Place {
	if getenv("KUBERNETES_SERVICE_HOST") != "" {
		p := podPlace(read, hostname)
		// Posés par le chart (Downward API), ils l'emportent : le nom d'un pod tronque celui
		// d'une longue release.
		if r := getenv("ARGONIS_HELM_RELEASE"); shell.Plain(r) {
			p.Release = r
		}
		if ns := getenv("ARGONIS_POD_NAMESPACE"); shell.Plain(ns) {
			p.Namespace = ns
		}
		return p
	}
	if exists("/.dockerenv") || exists("/run/.containerenv") {
		return Place{Kind: Container}
	}
	return Place{}
}

// podPlace : le pod, son espace de noms (lu dans le compte de service) et sa release (le
// Deployment, tiré du nom du pod) ; à défaut, les noms par défaut du chart.
func podPlace(read func(string) string, hostname func() (string, error)) Place {
	p := Place{Kind: Pod, Namespace: "argonis", Release: "argonis"}
	if ns := strings.TrimSpace(read("/var/run/secrets/kubernetes.io/serviceaccount/namespace")); shell.Plain(ns) {
		p.Namespace = ns
	}
	if h, err := hostname(); err == nil {
		if d := deploymentOf(h); shell.Plain(d) {
			p.Release = d
		}
	}
	return p
}

// deploymentOf : le Deployment d'un pod, d'après son nom (le nom d'hôte du conteneur) :
// <deployment>-<hachage du ReplicaSet>-<5 caractères>. Vide si le nom n'a pas cette forme.
func deploymentOf(pod string) string {
	parts := strings.Split(pod, "-")
	if len(parts) < 3 || len(parts[len(parts)-1]) != 5 {
		return ""
	}
	return strings.Join(parts[:len(parts)-2], "-")
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func readFile(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return string(b)
}

// InPod : Argonis tourne dans un pod.
func (p Place) InPod() bool { return p.Kind == Pod }

// OnHost : Argonis tourne en service systemd sur la machine.
func (p Place) OnHost() bool { return p.Kind == Host }

// Argonis : la commande qui lance « argonis args » là où tourne Argonis, avec les droits qu'il
// faut : sudo sur la machine, kubectl exec dans le conteneur web du pod, docker exec dans un
// conteneur.
func (p Place) Argonis(args string) string {
	switch p.Kind {
	case Pod:
		return p.Kubectl("exec deploy/" + p.Release + " -c web -- argonis " + args)
	case Container:
		return "docker exec <conteneur> argonis " + args
	case Host:
	}
	return "sudo argonis " + args
}

// Kubectl : la commande kubectl dans l'espace de noms d'Argonis.
func (p Place) Kubectl(args string) string { return "kubectl -n " + p.Namespace + " " + args }

// Restart : la commande qui redémarre Argonis (dashboard et collecteur).
func (p Place) Restart() string {
	switch p.Kind {
	case Pod:
		return p.Kubectl("rollout restart deploy/" + p.Release)
	case Container:
		return "docker restart <conteneur>"
	case Host:
	}
	return "sudo argonis restart"
}

// Logs : où lire le journal du collecteur.
func (p Place) Logs() string {
	switch p.Kind {
	case Pod:
		return p.Kubectl("logs deploy/" + p.Release + " -c collector")
	case Container:
		return "docker logs <conteneur>"
	case Host:
	}
	return "journalctl -u argonis-collector"
}

// Upgrade : la commande qui installe la dernière version (version : vX.Y.Z, ou vide).
func (p Place) Upgrade(version string) string {
	switch p.Kind {
	case Pod:
		cmd := "helm upgrade " + p.Release + " " + Chart + " -n " + p.Namespace + " --reuse-values"
		if v := strings.TrimPrefix(version, "v"); v != "" && shell.Plain(v) {
			cmd += " --version " + v
		}
		return cmd
	case Container:
		return "docker pull ghcr.io/lightinn/argonis:latest, puis recréez le conteneur"
	case Host:
	}
	return "sudo argonis update"
}

// Admin : qui lance les commandes d'administration, pour une phrase (« sur le serveur »).
func (p Place) Admin() string {
	switch p.Kind {
	case Pod:
		return "depuis un poste qui a accès au cluster"
	case Container:
		return "sur la machine du conteneur"
	case Host:
	}
	return "sur le serveur"
}

// Say : le texte d'un conseil écrit pour une machine (« sur le serveur : sudo argonis passkey
// add », « journalctl -u argonis-web »), traduit pour l'endroit où tourne Argonis. Sur une
// machine, il est rendu tel quel. Les messages s'écrivent ainsi une fois, et passent par ici.
func (p Place) Say(text string) string {
	if p.Kind == Host {
		return text
	}
	admin := p.Admin()
	pairs := []string{
		"sudo argonis ", p.Argonis(""),
		"sudo -u argonis argonis ", p.Argonis(""),
		"sur le serveur", admin,
		"Sur le serveur", strings.ToUpper(admin[:1]) + admin[1:],
		"journalctl -u argonis-web", p.webLogs(),
		"journalctl -u argonis-collector", p.Logs(),
		"sudo systemctl restart argonis-collector", p.Restart(),
		"sudo systemctl restart argonis-web", p.Restart(),
		"systemctl status argonis-collector", p.status(),
		"dans /etc/argonis/argonis.env", "dans " + p.envFile(),
		"dans /etc/argonis/collector.env", "dans " + p.envFile(),
		"dans /etc/argonis/web.env", "dans " + p.envFile(),
	}
	if p.Kind == Pod {
		pairs = append(pairs, "tunnel SSH", "kubectl port-forward")
	}
	return strings.NewReplacer(pairs...).Replace(text)
}

// webLogs : où lire le journal du dashboard.
func (p Place) webLogs() string {
	if p.Kind == Pod {
		return p.Kubectl("logs deploy/" + p.Release + " -c web")
	}
	return "docker logs <conteneur>"
}

// status : où voir si le collecteur tourne.
func (p Place) status() string {
	if p.Kind == Pod {
		return p.Kubectl("get pods")
	}
	return "docker ps"
}

// envFile : où se pose une variable ARGONIS_*, dans une phrase (« dans … »).
func (p Place) envFile() string {
	if p.Kind == Pod {
		return "la valeur extraEnv du chart"
	}
	return "l'environnement du conteneur"
}

// IngressUpgrade : la commande helm qui ouvre le dashboard par un Ingress en HTTPS, pour le
// domaine donné (un gabarit s'il n'est pas fait de caractères ordinaires). Chaque --set qui
// contient un crochet est entre apostrophes : zsh y verrait un motif de fichiers (« no matches
// found ») ; aucune valeur ne contient d'apostrophe ni de barre oblique, et la commande se lit
// de même sous sh, bash, zsh et fish.
func (p Place) IngressUpgrade(domain string) string {
	if !shell.Plain(domain) {
		domain = "<domaine>"
	}
	return "helm upgrade " + p.Release + " " + Chart + " -n " + p.Namespace + " --reuse-values" +
		" --set ingress.enabled=true --set ingress.host=" + domain +
		" --set 'ingress.tls[0].hosts[0]=" + domain + "' --set 'ingress.tls[0].secretName=" + p.Release + "-tls'"
}

// CertManagerIssuer : l'option qui demande le certificat à cert-manager. Le point du nom de
// l'annotation s'échappe pour helm (sinon il imbrique) ; entre apostrophes, le shell laisse
// passer la barre oblique telle quelle.
const CertManagerIssuer = `--set 'ingress.annotations.cert-manager\.io/cluster-issuer=letsencrypt'`
