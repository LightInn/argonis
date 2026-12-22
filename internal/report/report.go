// Package report définit l'inventaire d'une machine, tel que le secondaire l'envoie
// au principal (et tel que le principal l'enregistre pour lui-même).
package report

import (
	"regexp"
	"time"
)

// Package est un paquet installé, normalisé pour OSV.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	PURL      string `json:"purl,omitempty"`
	Location  string `json:"location,omitempty"`

	// Faits observés sur le paquet, pour l'analyse de pertinence. Tous facultatifs :
	// un collecteur plus ancien ne les envoie pas.
	DevOnly  bool     `json:"dev_only,omitempty"`  // groupe « dev » d'un lockfile
	LayerCmd string   `json:"layer_cmd,omitempty"` // commande de la couche d'image qui l'a installé
	Reach    bool     `json:"reach,omitempty"`     // Go : binaire analysé
	Linked   []string `json:"linked,omitempty"`    // Go : packages de ce module liés dans le binaire
	// Dep : rôle dans le projet (direct, indirect, system ; vide : inconnu). Via : pour une
	// dépendance indirecte, les dépendances directes qui la tirent.
	Dep string   `json:"dep,omitempty"`
	Via []string `json:"via,omitempty"`
	// Path : par où elle arrive, d'après le lockfile (« strapi > @vitejs/plugin-react > vite »).
	Path string `json:"path,omitempty"`
}

// Container décrit un conteneur.
type Container struct {
	Name    string `json:"name"`
	Image   string `json:"image"`
	ImageID string `json:"image_id"`
	// ImageDigest : condensat de l'image dans son registre (« sha256:… »), vide si inconnu
	// (image construite sur place, secondaire plus ancien). Il sert à savoir si un tag flottant
	// (latest) désigne encore l'image qui tourne.
	ImageDigest string `json:"image_digest,omitempty"`
	// TagMoved : le tag désigne maintenant une autre image, déjà téléchargée sur la machine ; le
	// conteneur tourne encore sur l'ancienne (il suffit de le recréer).
	TagMoved    bool              `json:"tag_moved,omitempty"`
	State       string            `json:"state"`
	Labels      map[string]string `json:"labels,omitempty"`
	PublicPorts []string          `json:"public_ports,omitempty"`
	// Addresses : pour un pod publié par Kubernetes (NodePort, LoadBalancer, hostPort), les
	// adresses par lesquelles ses ports publiés se joignent : celles des nœuds, de son
	// répartiteur, ses externalIPs. Absent : inconnues (nœuds illisibles, cloud, Ingress,
	// secondaire plus ancien). Aucune publique : son exposition n'est qu'à vérifier.
	Addresses []string `json:"addresses,omitempty"`
	Own       bool     `json:"own,omitempty"` // logiciel développé par l'utilisateur
	// Built : l'image a été construite sur la machine (docker compose build, ou sans condensat de
	// registre) ; Own l'est alors aussi. Absent d'un secondaire plus ancien.
	Built bool `json:"built,omitempty"`
	// Project regroupe les conteneurs d'une même application : projet docker compose,
	// application Kubernetes (part-of, Argo CD, Flux, Helm) ou espace de noms. Vide : inconnu
	// (secondaire plus ancien). Platform : composant de la plateforme (kube-system…).
	Project  string `json:"project,omitempty"`
	Platform bool   `json:"platform,omitempty"`
	// Deploy dit comment le conteneur est déployé, donc où et comment le mettre à jour.
	Deploy *Deploy `json:"deploy,omitempty"`
	// Command et Args : la commande que lance le conteneur quand son moteur la dit, avec la
	// sémantique de Kubernetes : Command remplace l'ENTRYPOINT de l'image et, sans Args, son CMD ;
	// Args remplace le CMD. Docker donne la commande entière (Command seul). Vides : celle de
	// l'image (Inventory.Start).
	Command []string `json:"command,omitempty"`
	Args    []string `json:"args,omitempty"`
	// RepoTags : les tags locaux de son image (Docker), lus avec elle, sans appel de plus. La
	// version du binaire Go qu'elle livre se lit aussi dessus (issue 39). Vides : Kubernetes,
	// démon muet, ou secondaire plus ancien.
	RepoTags []string `json:"repo_tags,omitempty"`
}

// Gestionnaires de déploiement (Deploy.Manager).
const (
	ManagerCompose   = "compose"        // docker compose
	ManagerCoolify   = "coolify"        // application ou service Coolify
	ManagerDocker    = "docker"         // docker run, sans gestionnaire connu
	ManagerHelm      = "helm"           // release Helm installée à la main
	ManagerFluxHelm  = "flux-helm"      // HelmRelease de Flux
	ManagerFluxKust  = "flux-kustomize" // Kustomization de Flux
	ManagerArgoCD    = "argocd"         // Application Argo CD
	ManagerKubectl   = "kubectl"        // manifeste appliqué à la main
	ManagerOperator  = "operator"       // ressource personnalisée dont un opérateur tire la charge de travail (Deploy.Owner)
	ManagerIncus     = "incus"          // instance Incus (machine)
	ManagerProxmox   = "proxmox"        // conteneur LXC de Proxmox VE (machine)
	RuntimeDocker    = "docker"
	RuntimeKube      = "kubernetes"
	RuntimeIncusHost = "incus"
	RuntimeProxmox   = "proxmox" // Instance : le numéro (vmid) du conteneur
)

// Deploy décrit le déploiement d'une cible. Tous les champs sont facultatifs.
type Deploy struct {
	Runtime string `json:"runtime,omitempty"` // docker, kubernetes, incus
	Manager string `json:"manager,omitempty"` // voir Manager*

	// Kubernetes
	// Cluster : nom du cluster (ARGONIS_CLUSTER_NAME, sinon l'empreinte de son autorité). Pour un
	// pod, le sien ; pour l'hôte (Report.HostDeploy), le cluster dont la machine est un nœud.
	Cluster      string `json:"cluster,omitempty"`
	Namespace    string `json:"namespace,omitempty"`
	Workload     string `json:"workload,omitempty"` // « Deployment/web », « StatefulSet/db »…
	Container    string `json:"container,omitempty"`
	Chart        string `json:"chart,omitempty"` // chart Helm (sans version)
	ChartVersion string `json:"chart_version,omitempty"`
	Release      string `json:"release,omitempty"` // release Helm, HelmRelease Flux ou Application Argo CD
	// PullSecrets : les imagePullSecrets du pod, « nom,nom » (dans son espace de noms). Une
	// chaîne et non une liste : Deploy reste comparable.
	PullSecrets string `json:"pull_secrets,omitempty"`
	// HelmChart : « espace/nom » de l'objet HelmChart de k3s qui pose la release (contrôleur Helm
	// de k3s, ou fichier de son dossier manifests) : c'est lui qui se change, pas la release.
	HelmChart string `json:"helm_chart,omitempty"`
	// Owner : la ressource personnalisée dont un opérateur tire la charge de travail,
	// « Genre.groupe/nom » (Elasticsearch.elasticsearch.k8s.elastic.co/logs) : c'est elle qui se
	// change, l'opérateur annulerait une modification de la charge de travail.
	Owner string `json:"owner,omitempty"`

	// docker compose
	ComposeProject string `json:"compose_project,omitempty"`
	ComposeDir     string `json:"compose_dir,omitempty"`
	Service        string `json:"service,omitempty"`
	// ComposeVersion : la version de Compose qui a lancé le conteneur (label
	// com.docker.compose.version) : 1.x se tape docker-compose, 2 et plus docker compose.
	ComposeVersion string `json:"compose_version,omitempty"`

	// Incus
	Instance     string `json:"instance,omitempty"`
	IncusProject string `json:"incus_project,omitempty"`
	// InstanceType : container (LXC, sur le noyau de l'hôte) ou virtual-machine (son propre
	// noyau). Vide : inconnu (secondaire plus ancien).
	InstanceType string `json:"instance_type,omitempty"`
}

// Types d'instance (Deploy.InstanceType).
const (
	InstanceContainer = "container"
	InstanceVM        = "virtual-machine"
)

// OnHostKernel : la machine est un conteneur LXC (Incus ou Proxmox), qui tourne sur le noyau de
// son hôte : ni mettre à jour son noyau ni la redémarrer n'y change le noyau qui tourne.
func (d *Deploy) OnHostKernel() bool {
	if d == nil || d.Instance == "" {
		return false
	}
	return d.Runtime == RuntimeProxmox || d.Runtime == RuntimeIncusHost && d.InstanceType == InstanceContainer
}

// Noms Incus : instance (nom d'hôte : lettres, chiffres, tirets, sans commencer par un chiffre)
// et projet. Ils finissent dans les commandes proposées (incus exec --project p instance) : un
// nom envoyé par un secondaire qui n'y ressemble pas est rejeté à l'ingestion.
var (
	incusInstance = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,62}$`)
	incusProject  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)
)

// ValidIncusInstance : un nom d'instance Incus.
func ValidIncusInstance(s string) bool { return incusInstance.MatchString(s) }

// ValidVMID : un numéro de conteneur Proxmox (100 à 999999999).
func ValidVMID(s string) bool { return vmid.MatchString(s) }

var vmid = regexp.MustCompile(`^[1-9]\d{2,8}$`)

// ValidKubeName : un nom d'objet Kubernetes (sous-domaine DNS, RFC 1123 : espace de noms,
// secret). Repris dans une commande proposée, tout autre texte est écarté.
func ValidKubeName(s string) bool { return len(s) <= 253 && kubeName.MatchString(s) }

var kubeName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)

// ValidIncusProject : un nom de projet Incus.
func ValidIncusProject(s string) bool { return incusProject.MatchString(s) }

// Inventory est l'inventaire des paquets d'une image ou de l'hôte.
type Inventory struct {
	Packages []Package `json:"packages"`
	Error    string    `json:"error,omitempty"` // inventaire en échec
	// Image : ses étiquettes OCI org.opencontainers.image.source (le dépôt d'où elle est
	// construite) et .revision (le commit). Vides : absentes, hôte, ou secondaire plus ancien.
	Source   string `json:"source,omitempty"`
	Revision string `json:"revision,omitempty"`
	// Version : son étiquette OCI org.opencontainers.image.version, telle que lue (issue 39 : la
	// version du binaire Go qu'elle livre, si une référence de l'image le désigne). Vide :
	// absente, ou secondaire plus ancien.
	Version string `json:"version,omitempty"`
	// Start : ce que l'image lance par défaut. nil : inconnu (hôte, secondaire plus ancien).
	Start *ImageStart `json:"start,omitempty"`
}

// ImageStart : la commande par défaut d'une image (ENTRYPOINT, CMD, WORKDIR de sa
// configuration) et, quand elle passe par npm, yarn, pnpm ou bun, les scripts du package.json
// de son dossier de travail.
type ImageStart struct {
	Entrypoint []string          `json:"entrypoint,omitempty"`
	Cmd        []string          `json:"cmd,omitempty"`
	WorkDir    string            `json:"workdir,omitempty"`
	Scripts    map[string]string `json:"scripts,omitempty"`
}

// Report est l'état d'une machine à un instant donné.
type Report struct {
	Node       string               `json:"node"`
	Version    string               `json:"version"`
	IntervalS  int64                `json:"interval_s"`
	HostName   string               `json:"host_name"`
	Host       Inventory            `json:"host"`
	Containers []Container          `json:"containers"`
	NoHost     bool                 `json:"no_host,omitempty"` // pas d'inventaire de l'hôte (Argonis tourne dans un pod)
	DockerOK   bool                 `json:"docker_ok"`         // false : liste des conteneurs indisponible, ne pas y toucher
	Images     map[string]Inventory `json:"images"`            // seulement les images que le principal ne connaît pas
	Warnings   []string             `json:"warnings,omitempty"`
	HostDeploy *Deploy              `json:"host_deploy,omitempty"` // l'hôte est une instance (Incus…)
	Kube       *KubeCluster         `json:"kube,omitempty"`        // le cluster dont la machine lit les pods
	Sources    []Source             `json:"sources,omitempty"`     // ce que chaque moteur a donné (sources.go)
	// KernelPkgs : « source version » des paquets du noyau qui tourne (« linux 6.8.0-155.155 »).
	// Les paquets de la même source dans une autre version sont d'anciens noyaux restés installés.
	KernelPkgs []string `json:"kernel_pkgs,omitempty"`
	// RebootRequired : un redémarrage attend (/var/run/reboot-required, ou un noyau plus récent
	// est installé sans être démarré).
	RebootRequired bool `json:"reboot_required,omitempty"`
	// RebootPkgs : les paquets qui ont demandé ce redémarrage (/var/run/reboot-required.pkgs),
	// quand la distribution les écrit.
	RebootPkgs []string `json:"reboot_pkgs,omitempty"`
	// Livepatch : les correctifs à chaud actifs du noyau (/sys/kernel/livepatch).
	Livepatch []string `json:"livepatch,omitempty"`
	// RestartServices : unités systemd dont un processus garde en mémoire une bibliothèque ou un
	// programme remplacé sur le disque par une mise à jour : la correction n'est active qu'après
	// leur redémarrage. Lu dans /proc, sans rien exécuter.
	RestartServices []string `json:"restart_services,omitempty"`
	// ContainerEngine : le moteur de conteneurs de la machine (services.Engine* ; "" : aucun vu).
	ContainerEngine string `json:"container_engine,omitempty"`
	// Addresses : les adresses de la machine (ni boucle locale ni lien), lues dans /proc/net.
	// Absent : inconnues (invité lu de l'extérieur, secondaire plus ancien). Aucune publique :
	// une écoute sur toutes les interfaces n'est qu'une exposition à vérifier.
	Addresses []string `json:"addresses,omitempty"`
	// Cloud : le cloud à NAT 1:1 qui héberge la machine (services.Cloud*, lu dans
	// /sys/class/dmi/id) : son adresse publique n'est pas sur ses interfaces.
	Cloud string `json:"cloud,omitempty"`
	// Services : services reconnus sur l'hôte (bases de données, serveurs web…), voir
	// internal/services. Absent d'un secondaire plus ancien.
	Services []Service `json:"services,omitempty"`
	// HostListen : les paquets de l'hôte qui écoutent sur le réseau, et si ce relevé est
	// complet. Absent (secondaire plus ancien, relevé impossible) : écoute inconnue.
	HostListen *Listen `json:"host_listen,omitempty"`
	// AutoUpdates : la machine installe-t-elle seule ses correctifs (unattended-upgrades,
	// dnf-automatic) ? Lu dans ses fichiers, sans rien exécuter. Absent : aucun outil installé,
	// ou secondaire plus ancien.
	AutoUpdates *AutoUpdates `json:"auto_updates,omitempty"`
	// InventoryVersion : le format d'inventaire de la machine qui envoie (store.InventoryVersion
	// de sa version). 0 : secondaire plus ancien, qui ne le dit pas. Le principal ne lui redemande
	// pas une image déjà lue dans un format qu'il ne connaît pas encore.
	InventoryVersion int `json:"inventory_version,omitempty"`
	// FollowError : pourquoi ce secondaire n'a pas pu suivre la version de son principal (sa
	// dernière tentative) ; vide : pas d'échec, ou secondaire plus ancien qui ne le dit pas.
	FollowError string `json:"follow_error,omitempty"`
}

// AutoUpdates : l'outil de mise à jour automatique de la machine et son dernier passage.
type AutoUpdates struct {
	Tool string `json:"tool"` // AutoAPT ou AutoDNF
	// Enabled : l'outil est configuré pour installer (pas seulement télécharger) et son
	// minuteur n'est pas masqué.
	Enabled bool `json:"enabled"`
	// SecurityOnly : il ne prend que les correctifs de sécurité (origines « -security »,
	// upgrade_type = security).
	SecurityOnly bool `json:"security_only,omitempty"`
	// LastRun : son dernier passage (horodatage de son minuteur ou de son journal) ; zéro : inconnu.
	LastRun time.Time `json:"last_run,omitzero"`
	// Lists : les listes de la poche de sécurité (apt) ont été lues. Pending : les paquets
	// sources (noms OSV) dont une version de la poche de sécurité attend d'être installée.
	Lists   bool     `json:"lists,omitempty"`
	Pending []string `json:"pending,omitempty"`
}

// Outils de mise à jour automatique reconnus.
const (
	AutoAPT = "unattended-upgrades"
	AutoDNF = "dnf-automatic"
)

// Listen : le relevé des sockets en écoute de l'hôte (TCP en écoute, UDP liées).
type Listen struct {
	// Complete : chaque socket en écoute a été rattachée à son processus, et chaque
	// processus de l'hôte à un paquet de l'inventaire ou à un programme hors paquet.
	Complete bool `json:"complete"`
	// Sources : paquets sources (noms OSV) dont un programme écoute, sans doublon.
	Sources []string `json:"sources,omitempty"`
	// Admin : les interfaces d'administration connues (services.AdminUIs) qu'un programme de la
	// machine sert sur une adresse joignable de l'extérieur. Champ ajouté : absent d'un
	// secondaire plus ancien.
	Admin []AdminListen `json:"admin,omitempty"`
}

// AdminListen : une interface d'administration en écoute (« docker-api », « 0.0.0.0:2375 »).
type AdminListen struct {
	UI     string `json:"ui"`
	Listen string `json:"listen"`
}

// Service est un service installé directement sur l'hôte (hors conteneur).
type Service struct {
	Name      string   `json:"name"`                // produit du catalogue : postgresql, mongodb, nginx…
	Version   string   `json:"version,omitempty"`   // version amont installée (« 15.4 ») ; vide : inconnue
	Package   string   `json:"package,omitempty"`   // paquet binaire du serveur (« postgresql-15 »)
	Source    string   `json:"source,omitempty"`    // nom du paquet pour OSV (source Debian) : ses failles sont celles du service
	Ecosystem string   `json:"ecosystem,omitempty"` // écosystème du paquet (« Debian:12 »)
	State     string   `json:"state,omitempty"`     // running ou stopped ; vide : inconnu (processus illisibles)
	Listen    []string `json:"listen,omitempty"`    // adresses TCP en écoute (« 0.0.0.0:5432 », « [::1]:6379 »)
	Vendor    bool     `json:"vendor,omitempty"`    // paquet du dépôt de l'éditeur, hors distribution
	// Binaries : tous les paquets binaires installés de la même source et version (postgresql-15,
	// postgresql-client-15, libpq5) : les failles de la source ne sont corrigées qu'en les mettant
	// tous à jour. Vide (secondaire plus ancien) : les failles restent au geste de l'hôte.
	Binaries []string `json:"binaries,omitempty"`
	// Serveur sans paquet (installé à la main) : son binaire, et d'où vient sa version, lue sans
	// rien exécuter : "path" (nom d'un dossier ou du binaire) ou "binary" (marque écrite dans le
	// binaire). Version vide : inconnue.
	Exe         string `json:"exe,omitempty"`
	VersionFrom string `json:"version_from,omitempty"`
	// Config : ce que les fichiers de configuration du service disent, lus sans rien exécuter
	// ni se connecter. Absent : aucun fichier trouvé (ou collecteur plus ancien).
	Config *ServiceConfig `json:"config,omitempty"`
	// Backup : la sauvegarde de la base trouvée sur la machine, cherchée sans rien exécuter
	// (configuration d'un outil, tâche planifiée, dump récent). Absent : non cherchée (produit
	// non couvert, machine illisible, collecteur plus ancien) ; Found faux : rien trouvé.
	Backup *Backup `json:"backup,omitempty"`
}

// Backup : où la sauvegarde d'une base a été trouvée. Ni commande ni valeur : l'outil reconnu
// et le fichier qui le dit (tâche cron, minuteur, configuration, dump).
type Backup struct {
	Found bool   `json:"found"`
	Tool  string `json:"tool,omitempty"` // pgbackrest, wal-g, barman, borgmatic, restic, pg_dump, mysqldump, mongodump… ; dump : un fichier de dump récent
	File  string `json:"file,omitempty"`
}

// ServiceConfig : la configuration d'un service, réduite à des emplacements. Aucune valeur n'en
// sort (ni mot de passe, ni adresse) : seulement le fichier et la ligne de chaque réglage relevé.
type ServiceConfig struct {
	Files  []string     `json:"files,omitempty"`  // fichiers lus
	Listen *ConfigLine  `json:"listen,omitempty"` // où l'adresse d'écoute est réglée (absent : valeur par défaut)
	Risks  []ConfigLine `json:"risks,omitempty"`  // réglages dangereux (services.Risk*)
}

// ConfigLine : un réglage relevé. File vide : la ligne de commande du processus ; Line 0 : le
// réglage est absent du fichier (sa valeur par défaut s'applique).
type ConfigLine struct {
	Code string `json:"code,omitempty"`
	File string `json:"file,omitempty"`
	Line int    `json:"line,omitempty"`
}

// Limites d'un envoi, pour qu'un secondaire défaillant ou compromis ne puisse pas
// saturer le principal.
const (
	MaxContainers     = 2000
	MaxImages         = 500
	MaxPackagesPerInv = 50000
	MaxFieldLen       = 512
	MaxLinkedPaths    = 3000
	MaxWarnings       = 50
	MaxKernelPkgs     = 16
	MaxRebootPkgs     = 32
	MaxRestart        = 64
	MaxServices       = 64
	MaxServiceListen  = 32
	MaxServiceBins    = 64
	MaxListenSources  = 256
	MaxAutoPending    = 1024
)
