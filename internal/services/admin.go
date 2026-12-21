package services

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/LightInn/argonis/internal/report"
)

// Interfaces d'administration : des programmes dont un port pilote la machine, ses déploiements,
// ses bases ou un cluster entier. Ouvert sur Internet, ce port est essayé en continu par des
// robots (mot de passe deviné ou réutilisé, faille connue, installation jamais terminée) : il
// mérite le même geste « Fermer à Internet » qu'une base ouverte. Elles se reconnaissent à
// l'image d'un conteneur et au port du conteneur publié, ou au programme de l'hôte qui écoute
// sur ce port.

// AdminUI : une interface d'administration connue.
type AdminUI struct {
	ID    string // identifiant stable (report.AdminListen.UI)
	Label string // nom affiché
	// What : ce qu'elle pilote, ce qu'on gagne à y entrer.
	What string
	// Images : dernier élément du nom d'image (sans registre ni tag) ; Exes : programmes de
	// l'hôte ; Ports : ports du conteneur (ou d'écoute de l'hôte) qui la servent.
	Images, Exes, Ports []string
	// Critical : sans authentification par défaut, et qui y entre prend la machine ou le cluster.
	Critical bool
	// Bind : le réglage qui la lie à l'adresse locale, pour un programme de l'hôte.
	Bind string
	// Flag : l'option de la commande du conteneur sans laquelle le port ne sert pas l'interface
	// (« --api.insecure » de Traefik : sans elle, son entrée 8080 n'existe pas) ; "" : aucune.
	Flag string
}

// Served : la commande du conteneur (Command et Args, report.Container) ouvre l'interface :
// son option Flag est posée, seule ou à « =true ». Une commande inconnue ne l'ouvre pas.
func (a *AdminUI) Served(command, args []string) bool {
	if a.Flag == "" {
		return true
	}
	on := func(s string) bool { return s == a.Flag || strings.EqualFold(s, a.Flag+"=true") }
	return slices.ContainsFunc(command, on) || slices.ContainsFunc(args, on)
}

// Identifiants des interfaces que le code nomme.
const (
	AdminCoolify   = "coolify"
	AdminTraefik   = "traefik"
	AdminDockerAPI = "docker-api"
	adminGrafana   = "grafana"
	adminNetdata   = "netdata"
	AdminEtcd      = "etcd"
)

// AdminUIs : la table des interfaces d'administration reconnues.
var AdminUIs = []AdminUI{
	{
		ID: AdminCoolify, Label: "Coolify", Images: []string{"coolify"}, Ports: []string{"8080"},
		What: "le tableau de bord de Coolify, en HTTP en clair, qui pilote tous ses déploiements, leurs secrets et ses serveurs (par SSH, en root)",
	},
	{
		ID: AdminTraefik, Label: "Traefik", Images: []string{"traefik"}, Ports: []string{"8080"}, Flag: "--api.insecure",
		What: "le tableau de bord et l'API de Traefik (--api.insecure), sans authentification : toutes les routes du proxy, ses services internes et leurs adresses",
	},
	{
		ID: "portainer", Label: "Portainer", Images: []string{"portainer", "portainer-ce", "portainer-ee"}, Ports: []string{"9000", "9443"},
		What: "Portainer, qui pilote Docker sur la machine : qui y entre la prend entière (une installation neuve donne le compte administrateur au premier venu)",
	},
	{
		ID: "adminer", Label: "Adminer", Images: []string{"adminer"}, Ports: []string{"8080"},
		What: "Adminer, qui ouvre toute base qu'il joint à qui en essaie le mot de passe, sans limite d'essais",
	},
	{
		ID: "phpmyadmin", Label: "phpMyAdmin", Images: []string{"phpmyadmin"}, Ports: []string{"80"},
		What: "phpMyAdmin, qui ouvre les bases MySQL et MariaDB qu'il joint à qui en essaie le mot de passe",
	},
	{
		ID: "pgadmin", Label: "pgAdmin", Images: []string{"pgadmin4"}, Ports: []string{"80", "443"},
		What: "pgAdmin, qui ouvre les bases PostgreSQL enregistrées, souvent avec leur mot de passe",
	},
	{
		ID: "kibana", Label: "Kibana", Images: []string{"kibana"}, Ports: []string{"5601"},
		What: "Kibana, qui lit et modifie les index d'Elasticsearch",
	},
	{
		ID: adminGrafana, Label: "Grafana", Images: []string{adminGrafana, "grafana-oss", "grafana-enterprise"}, Exes: []string{adminGrafana, "grafana-server"}, Ports: []string{"3000"},
		What: "Grafana, qui interroge toutes ses sources de données (bases, métriques, journaux), avec admin/admin tant que le mot de passe n'a pas été changé",
		Bind: "http_addr = 127.0.0.1 dans la section [server] de grafana.ini",
	},
	{
		ID: adminNetdata, Label: "Netdata", Images: []string{adminNetdata}, Exes: []string{adminNetdata}, Ports: []string{"19999"},
		What: "Netdata, sans authentification : processus, connexions, comptes et charge de la machine, en direct",
		Bind: "bind to = 127.0.0.1 dans la section [web] de netdata.conf",
	},
	{
		ID: "registry", Label: "registre Docker", Images: []string{"registry"}, Ports: []string{"5000"},
		What: "un registre d'images Docker : sans authentification, n'importe qui y lit les images (et les secrets restés dedans) et en pousse de piégées",
	},
	{
		// docker:dind sans TLS (DOCKER_TLS_CERTDIR vide) écoute sur 2375 ; avec TLS, sur 2376.
		ID: AdminDockerAPI, Label: "API Docker", Images: []string{"docker"}, Exes: []string{"dockerd"}, Ports: []string{"2375"},
		What:     "l'API du démon Docker, sans chiffrement ni authentification (le port 2375 est celui sans TLS) : quiconque la joint lance un conteneur privilégié qui monte la racine de la machine, et la prend",
		Critical: true,
		Bind:     "retirer « -H tcp://… » de la ligne de commande de dockerd (systemctl cat docker) ou « hosts » de /etc/docker/daemon.json ; à distance, « docker -H ssh://utilisateur@machine » passe par SSH sans port ouvert",
	},
	{
		// Ses réglages (tecnativa, linuxserver) refusent par défaut POST et la liste des
		// conteneurs : pas critique, mais ce qu'il laisse passer ne se lit pas d'ici.
		ID: "docker-socket-proxy", Label: "relais du socket Docker", Images: []string{"docker-socket-proxy", "socket-proxy"}, Ports: []string{"2375"},
		What: "un relais vers le socket Docker : ce qu'il laisse passer dépend de ses variables (CONTAINERS, IMAGES, POST…) ; ouvertes, il livre la configuration des conteneurs et leurs secrets, et avec POST=1 quiconque le joint lance un conteneur privilégié et prend la machine",
	},
	{
		// Pas critique : kubeadm pose --client-cert-auth=true, et sa ligne de commande ne se lit
		// pas toujours d'ici.
		ID: AdminEtcd, Label: AdminEtcd, Images: []string{AdminEtcd}, Exes: []string{AdminEtcd}, Ports: []string{"2379"},
		What: "etcd, la base d'un cluster Kubernetes et de tous ses Secrets : s'il n'exige pas de certificat client (--client-cert-auth, que kubeadm pose), quiconque le joint lit et réécrit le cluster",
		Bind: "--listen-client-urls sur https://127.0.0.1:2379 (et l'adresse privée des autres membres), avec --client-cert-auth",
	},
	{
		ID: "kubelet-ro", Label: "kubelet (port en lecture seule)", Exes: []string{"kubelet"}, Ports: []string{"10255"},
		What: "le port en lecture seule du kubelet, sans authentification : pods, images et variables d'environnement du nœud",
		Bind: "readOnlyPort: 0 dans la configuration du kubelet",
	},
}

// AdminByID : l'interface d'identifiant id.
func AdminByID(id string) (AdminUI, bool) {
	i := slices.IndexFunc(AdminUIs, func(a AdminUI) bool { return a.ID == id })
	if i < 0 {
		return AdminUI{}, false
	}
	return AdminUIs[i], true
}

// AdminOfImage : l'interface que sert une image de conteneur (« ghcr.io/coollabsio/coolify:4 »)
// sur le port containerPort du conteneur.
func AdminOfImage(image, containerPort string) (AdminUI, bool) {
	repo := imageRepo(image)
	for _, a := range AdminUIs {
		if slices.Contains(a.Images, repo) && slices.Contains(a.Ports, containerPort) {
			return a, true
		}
	}
	return AdminUI{}, false
}

// AdminFlag : l'option qui doit ouvrir l'interface que sert l'image (AdminUI.Flag), "" si aucune.
func AdminFlag(image string) string {
	repo := imageRepo(image)
	for _, a := range AdminUIs {
		if a.Flag != "" && slices.Contains(a.Images, repo) {
			return a.Flag
		}
	}
	return ""
}

// imageRepo : le dernier élément du nom d'une image, sans registre, tag ni condensat.
func imageRepo(image string) string {
	ref, _, _ := strings.Cut(image, "@")
	if i := strings.LastIndex(ref, "/"); i >= 0 {
		ref = ref[i+1:]
	}
	repo, _, _ := strings.Cut(ref, ":")
	return strings.ToLower(repo)
}

// adminOfExe : l'interface que sert le programme exe de l'hôte en écoutant sur port.
func adminOfExe(exe, port string) (AdminUI, bool) {
	base := filepath.Base(exe)
	for _, a := range AdminUIs {
		if slices.Contains(a.Exes, base) && slices.Contains(a.Ports, port) {
			return a, true
		}
	}
	return AdminUI{}, false
}

// MaxAdminListens borne les interfaces d'administration relevées sur une machine.
const MaxAdminListens = 32

// AdminListens : les interfaces d'administration de la machine qui écoutent sur une adresse
// joignable de l'extérieur (toutes les interfaces ou une adresse publique), d'après ses sockets
// en écoute. Un conteneur en réseau hôte compte : son port est celui de la machine.
func AdminListens(ls []Listener) []report.AdminListen {
	var out []report.AdminListen
	for _, l := range ls {
		if strings.HasPrefix(l.Addr, "udp/") || !PublicAddr(l.Addr) {
			continue
		}
		for _, o := range l.Owners {
			a, ok := adminOfExe(o.Exe, Port(l.Addr))
			x := report.AdminListen{UI: a.ID, Listen: l.Addr}
			if ok && !slices.Contains(out, x) && len(out) < MaxAdminListens {
				out = append(out, x)
			}
		}
	}
	return out
}

// ValidAdminListen : une interface reçue d'un secondaire (connue, servie par un programme de
// l'hôte, sur une adresse d'écoute bien formée et ouverte).
func ValidAdminListen(x report.AdminListen) bool {
	a, ok := AdminByID(x.UI)
	return ok && len(a.Exes) > 0 && slices.Contains(a.Ports, Port(x.Listen)) && PublicAddr(x.Listen)
}
