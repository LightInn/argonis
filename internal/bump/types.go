package bump

import "time"

// Genres de composants.
const (
	KindImage      = "image" // image de conteneur
	KindHelm       = "helm"  // chart Helm (dépôt HTTP ou OCI)
	KindProvider   = "terraform-provider"
	KindModule     = "terraform-module"
	KindCollection = "ansible-collection"
	KindRole       = "ansible-role"
	KindAction     = "github-action"
)

// Dep est un composant versionné repéré dans un dépôt ou sur un conteneur.
type Dep struct {
	Kind    string
	Name    string // image sans tag, chart, source de provider/module, collection, action
	Current string // version actuelle telle qu'écrite
	Repo    string // dépôt d'infrastructure ("" : conteneur en cours d'exécution)
	File    string // chemin relatif au dépôt
	Line    int    // 1 = première ligne
	// Registry complète le nom : URL du dépôt Helm, ou registre OCI.
	Registry string
	// Owner et Namespace : nom et espace de noms de l'objet qui porte la version (HelmRelease,
	// Deployment, Kustomization…). Ils servent à rattacher la ligne au pod qu'elle déploie.
	Owner, Namespace string
	// Constraint : opérateur devant la version (« ~> », « >= »…), conservé à la réécriture.
	Constraint string
	// Prefix : texte devant la version dans la ligne (utilisé à la réécriture).
	// Link : adresse web de la ligne (posée par le collecteur, pas par l'extraction).
	Link string
}

// ID identifie la dépendance de façon stable.
func (d Dep) ID() string {
	return d.Repo + "|" + d.File + "|" + d.Kind + "|" + d.Name + "|" + d.Registry
}

// Release est la dernière version connue d'un composant et ce qu'elle change.
type Release struct {
	Version   string
	SourceURL string // dépôt du projet (GitHub…), s'il est connu
	Notes     string // notes de version entre l'actuelle et la dernière
	URL       string // page de la dernière version
}

// Update est une mise à jour disponible.
type Update struct {
	Dep

	Latest    string
	Type      string // major, minor, patch, other
	SourceURL string
	Notes     string
	URL       string
	Floating  bool // la version actuelle est flottante (latest, branche) : à épingler
	CheckedAt time.Time
}
