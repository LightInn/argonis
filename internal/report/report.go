// Package report définit l'inventaire d'une machine, tel que le secondaire l'envoie
// au principal (et tel que le principal l'enregistre pour lui-même).
package report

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
}

// Container décrit un conteneur.
type Container struct {
	Name        string            `json:"name"`
	Image       string            `json:"image"`
	ImageID     string            `json:"image_id"`
	State       string            `json:"state"`
	Labels      map[string]string `json:"labels,omitempty"`
	PublicPorts []string          `json:"public_ports,omitempty"`
	Own         bool              `json:"own,omitempty"` // logiciel développé par l'utilisateur
	// Project regroupe les conteneurs d'une même application : projet docker compose,
	// application Kubernetes (part-of, Argo CD, Flux, Helm) ou espace de noms. Vide : inconnu
	// (secondaire plus ancien). Platform : composant de la plateforme (kube-system…).
	Project  string `json:"project,omitempty"`
	Platform bool   `json:"platform,omitempty"`
}

// Inventory est l'inventaire des paquets d'une image ou de l'hôte.
type Inventory struct {
	Packages []Package `json:"packages"`
	Error    string    `json:"error,omitempty"` // inventaire en échec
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
)
