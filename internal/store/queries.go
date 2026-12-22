package store

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/report"
)

// Counts compte les failles distinctes par sévérité.
type Counts struct {
	Critical, High, Medium, Low, Unknown int
	Fixable                              int // failles ayant un correctif publié
}

// Total renvoie le nombre total de failles.
func (c Counts) Total() int { return c.Critical + c.High + c.Medium + c.Low + c.Unknown }

func addCount(c *Counts, sev string, fixable bool) {
	switch sev {
	case osv.Critical:
		c.Critical++
	case osv.High:
		c.High++
	case osv.Medium:
		c.Medium++
	case osv.Low:
		c.Low++
	default:
		c.Unknown++
	}
	if fixable {
		c.Fixable++
	}
}

// TargetSummary est une ligne du tableau des cibles.
type TargetSummary struct {
	Target

	ClusterName string // nom lisible du cluster, quand il n'a que son empreinte (voir nameClusters)

	Packages    int
	Counts      Counts
	Relevant    Counts // failles pertinentes seulement (voir internal/relevance)
	Noise       int    // failles probablement non atteignables ou non utilisées
	Origin      string // own (développé par vous) ou used (utilisé tel quel)
	SourceError string
	ScannedAt   time.Time
	Folder      string   // dossier de la cible ("" : aucun, voir folders.go)
	Labels      []string // étiquettes de la cible
	// OwnFolder et OwnLabels : le dossier et les étiquettes choisis à la main (SetPlacement).
	OwnFolder string
	OwnLabels string
	// Nodes : les nœuds où tourne la même charge de travail Kubernetes (voir MergeReplicas),
	// nil si un seul.
	Nodes []string

	// ImageSource, ImageRevision : le dépôt et le commit d'où son image est construite
	// (étiquettes OCI, voir SetImageOrigin) ; vides : inconnus.
	ImageSource, ImageRevision string

	// Exposed : la cible est joignable de l'extérieur une fois tout pesé (déclarations, adresses
	// lues, décision « pas exposée ») : ce qui donne le bonus d'exposition à ses constats.
	Exposed bool
	// ExposureUnsure : Exposed n'est qu'une hypothèse (ExposurePrivate : port publié, aucune
	// adresse publique lue) ; le dashboard dit « exposée ? ».
	ExposureUnsure bool
	// Exposable : quelque chose l'expose (port publié hors boucle locale, service en écoute
	// publique, domaine) : la décision « pas exposée » peut s'y poser.
	Exposable bool
	// adminOff : la commande du conteneur ne pose pas l'option qui ouvre l'interface
	// d'administration de son image (services.AdminUI.Flag, --api.insecure de Traefik).
	adminOff bool
	// NotExposed : la décision « cette cible n'est pas exposée » (exposure_decision.go), tombée
	// ou non ; nil : aucune.
	NotExposed *ExposureDecision
}

// Overview regroupe les chiffres de la page d'accueil.
type Overview struct {
	Counts         Counts // par couple (cible, faille)
	Relevant       Counts // idem, failles pertinentes seulement
	Noise          int    // failles probablement non atteignables ou non utilisées
	Targets        []TargetSummary
	Packages       int
	Urgent         int // constats de priorité urgente
	UrgentRelevant int // dont ceux jugés pertinents
	Exploited      int // constats dans le catalogue KEV
	Dismissed      int // constats écartés (faux positifs, risques acceptés, reports)
	Feeds          map[string]Feed
	Sources        []ScanSource // relevé par source de chaque machine, les sources en échec d'abord
}

// Overview calcule la vue d'ensemble.
func (s *Store) Overview(ctx context.Context) (Overview, error) {
	sn, err := s.snap(ctx)
	if err != nil {
		return Overview{}, err
	}
	return sn.overviewOf(), nil
}

// TargetSummary renvoie une cible et ses compteurs.
func (s *Store) TargetSummary(ctx context.Context, id string) (TargetSummary, error) {
	sn, err := s.snap(ctx)
	if err != nil {
		return TargetSummary{}, err
	}
	all := sn.overviewOf().Targets
	for _, t := range all {
		if t.ID == id {
			t.Nodes = replicaNodes(t, all)
			return t, nil
		}
	}
	// Une lecture restreinte (dossier, étiquette) ne voit que les cibles présentes du dossier :
	// une cible absente n'a plus de dossier calculé, et celle d'un autre dossier n'existe pas.
	if FolderScope(ctx) != "" || LabelScope(ctx) != "" {
		return TargetSummary{}, sql.ErrNoRows
	}
	// Cible absente (disparue depuis moins de 7 jours) : pas de constats.
	ts, err := s.loadTargets(ctx, "t.id = ?", id)
	if err != nil {
		return TargetSummary{}, err
	}
	if len(ts) == 0 {
		return TargetSummary{}, sql.ErrNoRows
	}
	t := ts[0].TargetSummary
	if multi, err := s.multiCluster(ctx); err != nil {
		return TargetSummary{}, err
	} else if multi {
		t.Project = clusterProject(t.Project, ClusterOf(t.Deploy))
	}
	ov, err := s.OriginOverride(ctx, id)
	if err != nil {
		return TargetSummary{}, err
	}
	t.Origin = originOf(ov, t.Kind, t.CoolifyGit, t.Own)
	return t, nil
}

// Finding est une faille sur un paquet d'une cible.
type Finding struct {
	// Les trois parties communes à beaucoup de constats sont partagées, pas recopiées :
	// 75 000 constats tenaient 45 Mo quand chacun portait sa copie (600 octets), 13 Mo
	// ainsi. Leurs champs se lisent comme ceux du constat (f.TargetName, {{.Score}}) ;
	// elles appartiennent à l'instantané et ne se modifient jamais.
	*FindingTarget
	*FindingVuln
	*FindingPackage

	Fixed     string
	FirstSeen time.Time
	Priority  int    // 0 à 100
	Status    string // suivi : open, in_progress, postponed, accepted, false_positive
	Note      string // justification du statut
	Until     time.Time

	Relevance string             // pertinente, probablement non atteignable ou non utilisée (voir internal/relevance)
	Reasons   []relevance.Reason // pourquoi
}

// FindingTarget : ce qu'un constat sait de sa cible, commun à tous les constats de la cible.
type FindingTarget struct {
	// rebootPending : la cible attend un redémarrage (noyau plus récent installé, pas démarré).
	rebootPending bool
	Exposed       bool // cible joignable de l'extérieur
	// ExposureUnsure : Exposed n'est qu'une hypothèse (ExposurePrivate : port publié, aucune
	// adresse publique lue, geste « Vérifier ») ; le bonus reste, la raison est « assumed ».
	ExposureUnsure bool
	TargetID       string
	Node           string
	TargetName     string
	CoolifyName    string
	CoolifyProject string
	Project        string // projet de la cible (voir Target.Project)
	ClusterName    string // nom lisible du cluster (voir nameClusters)
	CoolifyGit     string // dépôt git de la cible (Coolify), s'il y en a un
	// BuiltFrom : la cible n'a pas de dépôt, mais son image, sans registre, est construite sur
	// place par une cible voisine qui en a un (« coolify_git » de celle-ci) : elle est à vous.
	BuiltFrom   string
	Deploy      *report.Deploy // comment la cible est déployée (partagé : ne pas modifier)
	Criticality string         // criticité manuelle de la cible
	Origin      string         // own ou used (voir origin.go)
	Folder      string         // dossier de la cible ("" : aucun, voir folders.go)
	Labels      []string       // étiquettes de la cible (partagées : ne pas modifier)
	// ImageSource, ImageRevision : le dépôt et le commit d'où son image est construite, d'après
	// ses étiquettes OCI ("" : inconnus).
	ImageSource, ImageRevision string

	Kind   string // type de cible : host, container…
	Role   string // rôle déclaré ou deviné (voir topology.go)
	Outage string // coupure tolérée déclarée ("" : non déclarée)
	Image  string // image de la cible (conteneur)
	// ImageDigest : condensat de cette image dans son registre ("" : inconnu).
	ImageDigest string
	// TagMoved : le tag désigne une autre image, déjà sur la machine (le conteneur est à recréer).
	TagMoved bool

	rankName, rankID uint64 // rangs alphabétiques de TargetName et TargetID (tri, voir rankParts)
}

// FindingVuln : ce qu'un constat sait de sa faille, commun à tous les constats de la faille.
type FindingVuln struct {
	VulnID     string
	CVEs       []string
	Summary    string
	Severity   string
	Score      float64
	KEV        bool    // dans le catalogue des failles exploitées (CISA)
	Ransomware bool    // exploitée par des rançongiciels
	EPSSKnown  bool    // un score EPSS existe (0 sinon : inconnu)
	EPSS       float64 // probabilité d'exploitation à 30 jours, 0 si inconnue
	Published  time.Time
	Impact     string // catégorie d'impact : RCE, TAKEOVER, CLIENT, DB, LEAK, CORRUPTION, BLACKOUT, VULN (voir internal/impact)
	// Inherited : la CVE que l'avis porte en alias, exploitée dans un autre logiciel : ni KEV ni EPSS
	// n'en sont repris (alias.go) ; vide sinon.
	Inherited string
	// Refs : les avis groupés de la distribution qui citent cette faille sur le même paquet (USN-…,
	// LSN-…, DSA-…), repliés sur elle (advisories.go).
	Refs []string

	rank uint64 // rang alphabétique de VulnID (tri, voir rankParts)
}

// FindingPackage : le paquet en cause, commun aux constats de ce paquet dans une même source
// (les répliques d'une image le partagent).
type FindingPackage struct {
	Ecosystem string
	Package   string
	Version   string
	Locations []string
	Dep       string   // rôle du paquet dans le projet : direct, indirect, system ("" : inconnu)
	Via       []string // dépendance indirecte : dépendances directes qui la tirent
	Path      string   // par où elle arrive, d'après le lockfile (« strapi > @vitejs/plugin-react > vite »)
	// Binaries : paquets binaires réellement installés pour ce paquet système (Package est
	// le paquet source, celui des fiches : qemu pour qemu-utils). nil : inconnu ou sans objet.
	Binaries []string
	// OSEnd : le système du paquet (Debian 11…) n'est plus suivi par la sécurité, ou bientôt ;
	// nil sinon (voir os_eol.go).
	OSEnd *OSEnd

	rankName, rankVersion uint64 // rangs alphabétiques de Package et Version (tri, voir rankParts)
}

// Installed : les paquets binaires installés, quand ils diffèrent du paquet source
// (« qemu-utils, qemu-block-extra » pour qemu) ; vide sinon.
func (p *FindingPackage) Installed() string {
	if len(p.Binaries) == 0 || (len(p.Binaries) == 1 && p.Binaries[0] == p.Package) {
		return ""
	}
	return strings.Join(p.Binaries, ", ")
}

// RelevanceLabel renvoie le libellé du niveau de pertinence.
func (f Finding) RelevanceLabel() string { return relevance.Label(f.Relevance) }

// Noisy indique un constat que la pertinence range hors de la liste par défaut.
func (f Finding) Noisy() bool { return relevance.Noise(f.Relevance) }

// StatusLabel renvoie le libellé du statut de suivi.
func (f Finding) StatusLabel() string { return StatusLabel(f.Status) }

// Dismissed indique un constat écarté de la liste par défaut.
func (f Finding) Dismissed() bool {
	return f.Status == StatusAccepted || f.Status == StatusFalsePositive || (f.Status == StatusPostponed && f.Until.After(time.Now()))
}

// Level renvoie le niveau de priorité du constat.
func (f Finding) Level() string { return PriorityLevel(f.Priority) }

// FindingFilter restreint la liste des constats.
type FindingFilter struct {
	TargetID    string
	Project     string
	VulnID      string
	Severity    string
	Query       string // recherche libre : identifiant, CVE, paquet, résumé
	FixableOnly bool
	WaitingOnly bool // sans version corrigée publiée
	KEVOnly     bool
	Priority    string // niveau minimal : urgent, haute, moyenne
	Dismissed   bool   // constats écartés seulement (faux positifs, risques acceptés, reports)
	All         bool   // écartés compris
	// Relevance restreint par pertinence : "" (tous), "relevant", "noise" (non atteignables
	// ou non utilisés), "unlikely" ou "unused".
	Relevance string
	Since     time.Time // constats apparus après cette date (zéro : tous)
	Offset    int       // constats correspondants à sauter (pagination)
	Limit     int
}

// Findings liste les constats, les plus graves d'abord (les pertinents avant le bruit).
func (s *Store) Findings(ctx context.Context, f FindingFilter) ([]Finding, error) {
	sn, err := s.snap(ctx)
	if err != nil {
		return nil, err
	}
	return sn.filter(f), nil
}

// FindingRefs renvoie, sans les copier, les constats qui passent le filtre : des pointeurs
// dans l'instantané partagé, à lire sans jamais les modifier. Pour parcourir beaucoup de
// constats (un dessin sur toutes les failles), là où Findings copierait chacun.
func (s *Store) FindingRefs(ctx context.Context, f FindingFilter) ([]*Finding, error) {
	sn, err := s.snap(ctx)
	if err != nil {
		return nil, err
	}
	return sn.refs(f), nil
}

// EachFinding passe à fn, sans les copier ni les ranger dans une tranche, les constats qui
// passent le filtre, dans l'ordre de la liste (décalage et limite ignorés). fn ne doit ni
// garder le pointeur ni modifier le constat.
func (s *Store) EachFinding(ctx context.Context, f FindingFilter, fn func(*Finding)) error {
	sn, err := s.snap(ctx)
	if err != nil {
		return err
	}
	sn.each(f, fn)
	return nil
}

// matches applique le filtre de pertinence ("" : tout).
func (f Finding) matches(want string) bool {
	switch want {
	case "":
		return true
	case "noise":
		return relevance.Noise(f.Relevance)
	}
	return f.Relevance == want
}
