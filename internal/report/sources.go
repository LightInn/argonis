package report

// Relevé par source : ce que chaque source de la machine a donné à ce passage, pour qu'une source
// muette (API Kubernetes refusée, socket Docker inaccessible, jeton Coolify révoqué, Incus
// injoignable) ne passe pas pour une machine sans rien à lire. Une source lue en entier a Error
// vide.

// Genres de source.
const (
	SourceDocker     = "docker"
	SourceKube       = "kubernetes"
	SourceIncus      = "incus"
	SourceProxmox    = "proxmox"
	SourceCoolify    = "coolify"
	SourceMachines   = "machines"   // autre source de machines
	SourceContainers = "conteneurs" // moteur inconnu : secondaire plus ancien, relevé tiré de son erreur
)

// RuntimeSourceKinds : les sources que relève l'inventaire d'une machine (Report.Sources).
var RuntimeSourceKinds = []string{SourceDocker, SourceKube, SourceContainers}

// Source : une source lue par la machine, et ce qu'elle a donné.
type Source struct {
	Kind string `json:"kind"`
	// Name : le cluster Kubernetes ; vide pour les autres sources.
	Name string `json:"name,omitempty"`
	// Node : le nœud Kubernetes dont la machine lit les pods ("" : tout le cluster).
	Node string `json:"node,omitempty"`
	// Kubeconfig : le fichier d'où viennent ses identifiants, sur la machine ("" : compte de
	// service du chart).
	Kubeconfig string `json:"kubeconfig,omitempty"`
	// Error : pourquoi la source n'a pas pu être lue ("" : lue en entier).
	Error string `json:"error,omitempty"`
	// Items : ce qu'elle a donné : conteneurs, instances, ressources Coolify.
	Items int `json:"items"`
	// Nodes : les nœuds du cluster, quand la machine peut les lister (nœud serveur).
	Nodes int `json:"nodes,omitempty"`
	// Unread : instances listées dont les paquets n'ont pas pu être lus (VM sans agent).
	Unread int `json:"unread,omitempty"`
	// Off : la source est sur la machine mais la configuration la coupe (ARGONIS_DOCKER=false,
	// ARGONIS_K3S=false, ARGONIS_INCUS=false, Coolify sans jeton) ; Items compte ce qu'elle
	// aurait donné, quand il se compte sans la lire.
	Off bool `json:"off,omitempty"`
}
