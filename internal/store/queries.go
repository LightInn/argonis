package store

import (
	"context"
	"database/sql"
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

	Packages    int
	Counts      Counts
	Relevant    Counts // failles pertinentes seulement (voir internal/relevance)
	Noise       int    // failles probablement non atteignables ou non utilisées
	Origin      string // own (développé par vous) ou used (utilisé tel quel)
	SourceError string
	ScannedAt   time.Time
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
	for _, t := range sn.overviewOf().Targets {
		if t.ID == id {
			return t, nil
		}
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
	ov, err := s.OriginOverride(ctx, id)
	if err != nil {
		return TargetSummary{}, err
	}
	t.Origin = originOf(ov, t.Kind, t.CoolifyGit, t.Own)
	return t, nil
}

// Finding est une faille sur un paquet d'une cible.
type Finding struct {
	// rebootPending : la cible attend un redémarrage (noyau plus récent installé, pas démarré).
	rebootPending  bool
	TargetID       string
	Node           string
	TargetName     string
	CoolifyName    string
	CoolifyProject string
	Project        string         // projet de la cible (voir Target.Project)
	CoolifyGit     string         // dépôt git de la cible (Coolify), s'il y en a un
	Deploy         *report.Deploy // comment la cible est déployée (partagé : ne pas modifier)
	Ecosystem      string
	Package        string
	Version        string
	Locations      []string
	VulnID         string
	CVEs           []string
	Summary        string
	Severity       string
	Score          float64
	Fixed          string
	FirstSeen      time.Time
	KEV            bool    // dans le catalogue des failles exploitées (CISA)
	Ransomware     bool    // exploitée par des rançongiciels
	EPSS           float64 // probabilité d'exploitation à 30 jours, 0 si inconnue
	Exposed        bool    // cible joignable de l'extérieur
	Priority       int     // 0 à 100
	Criticality    string  // criticité manuelle de la cible
	Status         string  // suivi : open, in_progress, postponed, accepted, false_positive
	Note           string  // justification du statut
	Until          time.Time

	EPSSKnown bool               // un score EPSS existe (0 sinon : inconnu)
	Published time.Time          // date de publication de la faille
	Origin    string             // own ou used (voir origin.go)
	Relevance string             // pertinente, probablement non atteignable ou non utilisée (voir internal/relevance)
	Reasons   []relevance.Reason // pourquoi
	Impact    string             // catégorie d'impact : RCE, TAKEOVER, CLIENT, DB, LEAK, CORRUPTION, BLACKOUT, VULN (voir internal/impact)

	Kind   string // type de cible : host, container…
	Role   string // rôle déclaré ou deviné (voir topology.go)
	Outage string // coupure tolérée déclarée ("" : non déclarée)

	Dep   string   // rôle du paquet dans le projet : direct, indirect, system ("" : inconnu)
	Via   []string // dépendance indirecte : dépendances directes qui la tirent
	Image string   // image de la cible (conteneur)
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
