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

// ErrInvalid signale une valeur refusée (statut, criticité, date).
var ErrInvalid = errors.New("valeur invalide")

// ErrNote est renvoyé quand un statut exige une justification.
var ErrNote = errors.New("une justification est demandée pour un faux positif ou un risque accepté")

// SetTriage change le statut d'un constat (cible, faille). Le report exige une date
// future ; faux positif et risque accepté exigent une justification. Chaque changement
// est gardé dans l'historique.
func (s *Store) SetTriage(ctx context.Context, targetID, vulnID, status, note string, until time.Time) error {
	note = strings.TrimSpace(note)
	if len(note) > 1000 {
		note = note[:1000]
	}
	untilS := ""
	switch status {
	case StatusOpen, StatusInProgress:
	case StatusPostponed:
		if !until.After(time.Now()) {
			return fmt.Errorf("%w : date de report dans le passé", ErrInvalid)
		}
		untilS = until.UTC().Format(time.RFC3339)
	case StatusAccepted, StatusFalsePositive:
		if note == "" {
			return ErrNote
		}
	default:
		return fmt.Errorf("%w : statut %q", ErrInvalid, status)
	}
	ts := now()
	return s.tx(ctx, func(tx *sql.Tx) error {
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
		} else if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO triage(target_id, vuln_id, status, note, until, updated_at)
VALUES (?, ?, ?, ?, ?, ?)`, targetID, vulnID, status, note, untilS, ts); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO triage_log(target_id, vuln_id, status, note, until, at) VALUES (?, ?, ?, ?, ?, ?)`,
			targetID, vulnID, status, note, untilS, ts)
		return err
	})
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
	switch c {
	case CriticalityHigh, CriticalityNormal, CriticalityLow:
	default:
		return fmt.Errorf("%w : criticité %q", ErrInvalid, c)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE targets SET id=id WHERE id=?`, targetID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	if c == CriticalityNormal {
		_, err = s.db.ExecContext(ctx, `DELETE FROM target_settings WHERE target_id=?`, targetID)
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT OR REPLACE INTO target_settings(target_id, criticality) VALUES (?, ?)`, targetID, c)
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
}

// ResolvedTriage liste les constats suivis qui ne sont plus présents (corrigés).
func (s *Store) ResolvedTriage(ctx context.Context) ([]Resolved, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT tr.target_id, tr.vuln_id, tr.status, tr.updated_at FROM triage tr
WHERE NOT EXISTS (`+findingExists+`)
ORDER BY tr.updated_at DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Resolved
	for rows.Next() {
		var r Resolved
		var at string
		if err := rows.Scan(&r.TargetID, &r.VulnID, &r.Status, &at); err != nil {
			return nil, err
		}
		r.UpdatedAt = ParseTime(at)
		out = append(out, r)
	}
	return out, rows.Err()
}

// findingExists teste qu'un suivi (alias tr) correspond encore à un constat présent.
const findingExists = `SELECT 1 FROM targets t
JOIN packages p ON p.source = t.source
JOIN package_vulns pv ON pv.ecosystem = p.ecosystem AND pv.name = p.name AND pv.version = p.version
WHERE t.id = tr.target_id AND pv.vuln_id = tr.vuln_id AND t.present = 1`

// hiddenTriage est vrai pour un constat écarté (faux positif, risque accepté, ou
// report pas encore échu). La requête doit exposer t.id et v.id ou pv.vuln_id.
func hiddenTriage(vulnCol string) string {
	return `EXISTS (SELECT 1 FROM triage tr WHERE tr.target_id = t.id AND tr.vuln_id = ` + vulnCol + `
	AND (tr.status IN ('accepted', 'false_positive') OR (tr.status = 'postponed' AND tr.until > strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))))`
}
