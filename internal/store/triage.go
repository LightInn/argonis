package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const triageSchema = `
CREATE TABLE IF NOT EXISTS triage (
	target_id TEXT NOT NULL,
	vuln_id TEXT NOT NULL,
	status TEXT NOT NULL,
	note TEXT NOT NULL DEFAULT '',
	until TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL,
	PRIMARY KEY (target_id, vuln_id)
);
CREATE TABLE IF NOT EXISTS triage_log (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	target_id TEXT NOT NULL,
	vuln_id TEXT NOT NULL,
	status TEXT NOT NULL,
	note TEXT NOT NULL DEFAULT '',
	until TEXT NOT NULL DEFAULT '',
	at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS triage_log_key ON triage_log(target_id, vuln_id);
CREATE TABLE IF NOT EXISTS target_settings (
	target_id TEXT PRIMARY KEY,
	criticality TEXT NOT NULL DEFAULT 'normale'
);
`

// Statuts de suivi d'un constat. « open » est implicite (aucune ligne).
const (
	StatusOpen          = "open"
	StatusInProgress    = "in_progress"
	StatusPostponed     = "postponed"
	StatusAccepted      = "accepted"
	StatusFalsePositive = "false_positive"
)

// StatusLabel donne le libellé d'un statut.
func StatusLabel(s string) string {
	switch s {
	case StatusInProgress:
		return "en cours"
	case StatusPostponed:
		return "reportée"
	case StatusAccepted:
		return "risque accepté"
	case StatusFalsePositive:
		return "faux positif"
	}
	return "à traiter"
}

// Statuses liste les statuts dans l'ordre de l'interface.
var Statuses = []string{StatusOpen, StatusInProgress, StatusPostponed, StatusAccepted, StatusFalsePositive}

// Criticités manuelles d'une cible et leur effet sur la priorité.
const (
	CriticalityHigh   = "critique"
	CriticalityNormal = "normale"
	CriticalityLow    = "faible"
)

// CriticalityBonus est l'ajustement de priorité d'une criticité.
func CriticalityBonus(c string) int {
	switch c {
	case CriticalityHigh:
		return 10
	case CriticalityLow:
		return -15
	}
	return 0
}

// Étiquettes d'environnement : env:prod relève la criticité d'une cible, env:test l'abaisse.
// Une criticité choisie à la main (critique ou faible) l'emporte toujours.
const (
	LabelProd = "env:prod"
	LabelTest = "env:test"
)

// LabelCriticality : la criticité appliquée, d'après la criticité manuelle et les étiquettes.
func LabelCriticality(manual string, labels []string) string {
	switch {
	case manual != "" && manual != CriticalityNormal:
		return manual
	case HasLabel(labels, LabelProd):
		return CriticalityHigh
	case HasLabel(labels, LabelTest):
		return CriticalityLow
	}
	return CriticalityNormal
}

// ErrInvalid signale une valeur refusée (statut, criticité, date).
var ErrInvalid = errors.New("valeur invalide")

// ErrNote est renvoyé quand un statut exige une justification.
var ErrNote = errors.New("une justification est demandée pour un faux positif ou un risque accepté")

// SetTriage change le statut d'un constat (cible, faille). Le report exige une date
// future ; faux positif et risque accepté exigent une justification. Chaque changement
// est gardé dans l'historique.
func (s *Store) SetTriage(ctx context.Context, targetID, vulnID, status, note string, until time.Time) error {
	defer s.InvalidateReadCache()
	note = strings.TrimSpace(note)
	if len(note) > 1000 {
		note = note[:1000]
	}
	untilS, err := triageUntil(status, note, until)
	if err != nil {
		return err
	}
	ts := now()
	return s.tx(ctx, func(tx *sql.Tx) error {
		by, err := actorLabel(ctx, tx)
		if err != nil {
			return err
		}
		return writeTriage(ctx, tx, targetID, vulnID, status, note, untilS, ts, by)
	})
}

// writeTriage enregistre la décision sur un constat, avec son auteur (by), et la garde dans
// l'historique.
func writeTriage(ctx context.Context, tx *sql.Tx, targetID, vulnID, status, note, untilS, ts, by string) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM targets WHERE id=?`, targetID).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	if status == StatusOpen {
		if _, err := tx.ExecContext(ctx, `DELETE FROM triage WHERE target_id=? AND vuln_id=?`, targetID, vulnID); err != nil {
			return err
		}
	} else if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO triage(target_id, vuln_id, status, note, until, updated_at, decided_by)
VALUES (?, ?, ?, ?, ?, ?, ?)`, targetID, vulnID, status, note, untilS, ts, by); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO triage_log(target_id, vuln_id, status, note, until, at, decided_by) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		targetID, vulnID, status, note, untilS, ts, by)
	return err
}

// triageUntil vérifie la décision et rend la date de fin d'un report ("" sinon).
func triageUntil(status, note string, until time.Time) (string, error) {
	switch status {
	case StatusOpen, StatusInProgress:
	case StatusPostponed:
		if !until.After(time.Now()) {
			return "", fmt.Errorf("%w : date de report dans le passé", ErrInvalid)
		}
		return until.UTC().Format(time.RFC3339), nil
	case StatusAccepted, StatusFalsePositive:
		if note == "" {
			return "", ErrNote
		}
	default:
		return "", fmt.Errorf("%w : statut %q", ErrInvalid, status)
	}
	return "", nil
}

// TriageEvent est une ligne de l'historique de suivi.
type TriageEvent struct {
	Status string
	Note   string
	Until  time.Time
	At     time.Time
}

// TriageLog renvoie l'historique d'un constat, le plus récent d'abord.
func (s *Store) TriageLog(ctx context.Context, targetID, vulnID string) ([]TriageEvent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT status, note, until, at FROM triage_log WHERE target_id=? AND vuln_id=? ORDER BY id DESC LIMIT 50`,
		targetID, vulnID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TriageEvent
	for rows.Next() {
		var e TriageEvent
		var until, at string
		if err := rows.Scan(&e.Status, &e.Note, &until, &at); err != nil {
			return nil, err
		}
		e.Until, e.At = ParseTime(until), ParseTime(at)
		out = append(out, e)
	}
	return out, rows.Err()
}

// SetCriticality règle la criticité manuelle d'une cible.
func (s *Store) SetCriticality(ctx context.Context, targetID, c string) error {
	defer s.InvalidateReadCache()
	switch c {
	case CriticalityHigh, CriticalityNormal, CriticalityLow:
	default:
		return fmt.Errorf("%w : criticité %q", ErrInvalid, c)
	}
	res, err := s.exec(ctx, `UPDATE targets SET id=id WHERE id=?`, targetID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	_, err = s.exec(ctx, `INSERT INTO target_settings(target_id, criticality) VALUES (?, ?)
		ON CONFLICT(target_id) DO UPDATE SET criticality=excluded.criticality`, targetID, c)
	return err
}

// Criticality renvoie la criticité d'une cible.
func (s *Store) Criticality(ctx context.Context, targetID string) (string, error) {
	var c string
	err := s.db.QueryRowContext(ctx, `SELECT criticality FROM target_settings WHERE target_id=?`, targetID).Scan(&c)
	if err == sql.ErrNoRows {
		return CriticalityNormal, nil
	}
	return c, err
}

// Resolved est un constat suivi qui a disparu : paquet mis à jour ou cible retirée.
type Resolved struct {
	TargetID  string
	VulnID    string
	Status    string // dernier statut avant disparition
	UpdatedAt time.Time
	Stage     string // déployé, ou vérifié quand la cible est toujours inventoriée sans la faille 24 h après
}

// StageLabel renvoie le libellé de l'étape du constat disparu.
func (r Resolved) StageLabel() string { return StageLabel(r.Stage) }

// verifyAfter est le délai d'inventaires sans la faille au-delà duquel une correction
// déployée est tenue pour vérifiée.
const verifyAfter = 24 * time.Hour

// ResolvedTriage liste les constats suivis qui ne sont plus présents (corrigés), sur les
// cibles du périmètre sc (une cible retirée y compte selon les règles d'aujourd'hui).
func (s *Store) ResolvedTriage(ctx context.Context, sc Scope) ([]Resolved, error) {
	sn, err := s.snapAll(ctx)
	if err != nil {
		return nil, err
	}
	in, err := s.targetsIn(ctx, sc)
	if err != nil {
		return nil, err
	}
	var out []Resolved
	// « Toujours inventoriée » : la cible est présente et sa machine a envoyé un inventaire depuis
	// (nodes.last_seen avance à chaque tour ; targets.last_seen ne bouge plus pour une cible
	// présente qui ne change pas).
	err = s.each(ctx, `SELECT tr.target_id, tr.vuln_id, tr.status, tr.updated_at, COALESCE(t.present, 0), COALESCE(n.last_seen, '')
		FROM triage tr LEFT JOIN targets t ON t.id = tr.target_id LEFT JOIN nodes n ON n.name = t.node
		ORDER BY tr.updated_at DESC`, func(r *sql.Rows) error {
		var x Resolved
		var at, seen string
		var present bool
		if err := r.Scan(&x.TargetID, &x.VulnID, &x.Status, &at, &present, &seen); err != nil {
			return err
		}
		if len(out) < 200 && !sn.has(x.TargetID, x.VulnID) && (in == nil || in[x.TargetID]) {
			x.UpdatedAt = ParseTime(at)
			x.Stage = StageDeployed
			if present && ParseTime(seen).Sub(x.UpdatedAt) >= verifyAfter {
				x.Stage = StageVerified
			}
			out = append(out, x)
		}
		return nil
	})
	return out, err
}
