package store

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/relevance"
)

// Décision groupée : une même faille sur un même paquet revient sur chaque image d'un projet,
// et à chaque version du paquet (cinq versions de vite, cinq lignes par avis et par image).
// Le groupe d'un constat, ce sont tous les constats de la même faille, sur le même paquet
// (toutes versions), dans le même projet (projectOf), limités à ce que l'accès laisse voir
// (WithFolder). Une décision groupée s'écrit, constat par constat, dans le même historique.

// TriageGroup : le groupe d'un constat.
type TriageGroup struct {
	VulnID, Package, Project string
	// Targets : les cibles du groupe (la décision se pose par cible et faille), triées, la
	// cible du constat désigné comprise ; Findings : les constats qu'elles portent (une ligne
	// par version du paquet).
	Targets  []string
	Findings int
	// Replaced : les constats du groupe, sur d'autres cibles, qui portent déjà une décision (en
	// cours, report, risque accepté, faux positif) : la décision groupée la remplace.
	Replaced int
	// AllTargets, AllFindings : la même faille sur le même paquet, tous projets confondus.
	AllTargets, AllFindings int
	// Status et Note : la décision qu'Argonis propose quand il sait pourquoi le constat est
	// hors d'atteinte (voir Suggest) ; vides sinon.
	Status, Note string
}

// Size : le nombre de constats que décide le groupe.
func (g TriageGroup) Size() int { return g.Findings }

// TriageGroupOf rend le groupe du constat (cible, faille). sql.ErrNoRows : constat inconnu (ou
// hors de l'accès).
func (s *Store) TriageGroupOf(ctx context.Context, targetID, vulnID string) (TriageGroup, error) {
	return s.triageGroup(ctx, targetID, vulnID, false)
}

// triageGroup : le groupe du constat, dans son projet ou, everywhere, dans tous ceux que l'accès
// laisse voir (Project est alors vide).
func (s *Store) triageGroup(ctx context.Context, targetID, vulnID string, everywhere bool) (TriageGroup, error) {
	fs, err := s.FindingRefs(ctx, FindingFilter{VulnID: vulnID, All: true})
	if err != nil {
		return TriageGroup{}, err
	}
	at := slices.IndexFunc(fs, func(f *Finding) bool { return f.TargetID == targetID })
	if at < 0 {
		return TriageGroup{}, sql.ErrNoRows
	}
	anchor := fs[at]
	g := TriageGroup{VulnID: vulnID, Package: anchor.Package, Project: projectOf(anchor)}
	g.Status, g.Note = Suggest(anchor)
	if everywhere {
		g.Project = ""
	}
	all := map[string]bool{}
	for _, f := range fs {
		if f.Ecosystem != anchor.Ecosystem || f.Package != anchor.Package {
			continue
		}
		g.AllFindings++
		all[f.TargetID] = true
		if everywhere || projectOf(f) == g.Project {
			addToGroup(&g, f, targetID)
		}
	}
	g.AllTargets = len(all)
	slices.Sort(g.Targets)
	return g, nil
}

// addToGroup compte un constat dans le groupe du constat de targetID.
func addToGroup(g *TriageGroup, f *Finding, targetID string) {
	g.Findings++
	if f.TargetID != targetID && f.Status != StatusOpen {
		g.Replaced++
	}
	if !slices.Contains(g.Targets, f.TargetID) {
		g.Targets = append(g.Targets, f.TargetID)
	}
}

// SetTriageGroup pose la même décision sur tous les constats du groupe du constat (cible,
// faille), en une transaction : mêmes règles que SetTriage, même historique, une ligne par
// cible ; une décision déjà posée sur une autre cible du groupe est remplacée (Replaced, compté
// avant l'écriture). Rend le groupe décidé.
func (s *Store) SetTriageGroup(ctx context.Context, targetID, vulnID, status, note string, until time.Time) (TriageGroup, error) {
	return s.setTriageGroup(ctx, targetID, vulnID, status, note, until, false)
}

// SetTriageEverywhere : comme SetTriageGroup, sur toutes les cibles que l'accès laisse voir, tous
// projets confondus : un avis qui ne vise pas ce paquet est un faux positif partout.
func (s *Store) SetTriageEverywhere(ctx context.Context, targetID, vulnID, status, note string, until time.Time) (TriageGroup, error) {
	return s.setTriageGroup(ctx, targetID, vulnID, status, note, until, true)
}

func (s *Store) setTriageGroup(ctx context.Context, targetID, vulnID, status, note string, until time.Time, everywhere bool) (TriageGroup, error) {
	defer s.InvalidateReadCache()
	note = strings.TrimSpace(note)
	if len(note) > 1000 {
		note = note[:1000]
	}
	untilS, err := triageUntil(status, note, until)
	if err != nil {
		return TriageGroup{}, err
	}
	g, err := s.triageGroup(ctx, targetID, vulnID, everywhere)
	if err != nil {
		return TriageGroup{}, err
	}
	ts := now()
	err = s.tx(ctx, func(tx *sql.Tx) error {
		by, err := actorLabel(ctx, tx)
		if err != nil {
			return err
		}
		for _, t := range g.Targets {
			if err := writeTriage(ctx, tx, t, vulnID, status, note, untilS, ts, by); err != nil {
				return err
			}
		}
		return nil
	})
	return g, err
}

// Suggest : la décision qu'Argonis propose pour un constat qu'il range hors d'atteinte sur un
// fait constaté (raison detected) : faux positif quand le code visé n'est pas là ou pas
// exécuté (unused), risque accepté quand il est présent mais probablement hors d'atteinte
// (unlikely). La justification reprend ces faits. Vides : rien de constaté, rien à proposer
// (une hypothèse ne suffit pas à écarter un constat).
func Suggest(f *Finding) (status, note string) {
	if !relevance.Noise(f.Relevance) {
		return "", ""
	}
	var facts []string
	for _, r := range f.Reasons {
		if r.Basis == relevance.Detected {
			facts = append(facts, r.Text)
		}
	}
	if len(facts) == 0 {
		return "", ""
	}
	status = StatusAccepted
	if f.Relevance == relevance.Unused {
		status = StatusFalsePositive
	}
	note = "Argonis : " + strings.Join(facts, " ")
	if len(note) > 1000 {
		note = note[:1000]
	}
	return status, note
}
