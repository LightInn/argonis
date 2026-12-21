package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// Les décisions sur un geste entier.
//
// Le suivi d'une faille porte sur un couple cible + faille ; un geste (« Migrer MongoDB 5.0 »,
// une reconstruction qui corrige 50 failles) se décide d'un coup : en cours, reporté jusqu'au,
// risque accepté avec sa raison. La décision est gardée par identifiant de geste avec ce qu'il
// était à ce moment : l'empreinte de ses failles et sa pression (urgent, failles exploitées en
// vrai, niveau de priorité). Elle tombe d'elle-même si le geste devient plus pressant (comme
// une alerte de geste est réannoncée, voir notify/gestures.go), ou à la fin d'un report. Tant
// qu'elle tient, le geste sort des urgents et des comptes de ce qu'il y a à faire, et reste
// listé à part, replié. Ses failles ne changent pas de statut : rien n'est masqué.

const actionDecisionSchema = `
CREATE TABLE IF NOT EXISTS action_decisions (
	action_id TEXT PRIMARY KEY,
	status TEXT NOT NULL,
	note TEXT NOT NULL DEFAULT '',
	until TEXT NOT NULL DEFAULT '',
	vulns TEXT NOT NULL DEFAULT '',
	fixes INTEGER NOT NULL DEFAULT 0,
	urgent INTEGER NOT NULL DEFAULT 0,
	exploited INTEGER NOT NULL DEFAULT 0,
	level INTEGER NOT NULL DEFAULT 0,
	decided_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS action_decision_log (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	action_id TEXT NOT NULL,
	title TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL,
	note TEXT NOT NULL DEFAULT '',
	until TEXT NOT NULL DEFAULT '',
	at TEXT NOT NULL
);
`

// ActionDecision : la décision prise sur un geste.
type ActionDecision struct {
	Status    string // in_progress, postponed ou accepted
	Note      string
	Until     time.Time // fin du report
	DecidedAt time.Time
	// Changed : les failles du geste ne sont plus celles du jour de la décision (sans le rendre
	// plus pressant : la décision tient).
	Changed bool
	// Lapsed : la décision ne tient plus (geste plus pressant, report échu) ; le geste compte de
	// nouveau. Why dit pourquoi.
	Lapsed bool
	Why    string
}

// decisionRow : une décision enregistrée et ce qu'était le geste ce jour-là.
type decisionRow struct {
	ActionDecision

	vulns                   string
	fixes, exploited, level int
	urgent                  bool
}

// Decided dit si une décision tient sur le geste (il sort des urgents et des comptes).
func (a *Action) Decided() bool { return a.Decision != nil && !a.Decision.Lapsed }

// fingerprint : l'empreinte des failles que corrige le geste.
func (a *Action) fingerprint() string {
	h := sha256.New()
	for _, v := range slices.Sorted(maps.Keys(a.fixed)) {
		h.Write([]byte(v + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil)[:12])
}

// pressure : ce qui rend un geste plus pressant (urgent, failles exploitées, niveau de priorité).
func (a *Action) pressure() (urgent bool, exploited, level int) {
	return a.Urgent, a.Exploited, levelRank(PriorityLevel(a.Priority))
}

// ErrNoAction : le geste n'est pas (ou plus) dans le plan.
var ErrNoAction = fmt.Errorf("%w : geste inconnu ou déjà fait", ErrInvalid)

// SetActionDecision décide d'un geste du plan : en cours, reporté jusqu'à until, risque accepté
// (avec sa raison), ou « open » pour retirer la décision. Le geste doit être dans le plan : on
// garde ce qu'il est aujourd'hui pour savoir s'il devient plus pressant. Chaque décision est
// gardée dans l'historique.
func (s *Store) SetActionDecision(ctx context.Context, actionID, status, note string, until time.Time) (Action, error) {
	note = strings.TrimSpace(note)
	if len(note) > 1000 {
		note = note[:1000]
	}
	if status == StatusFalsePositive {
		return Action{}, fmt.Errorf("%w : statut %q (un geste se décide : en cours, report, risque accepté)", ErrInvalid, status)
	}
	untilS, err := triageUntil(status, note, until)
	if err != nil {
		return Action{}, err
	}
	plan, err := s.Actions(ctx, "", "")
	if err != nil {
		return Action{}, err
	}
	i := slices.IndexFunc(plan.Actions, func(a Action) bool { return a.ID == actionID })
	if i < 0 {
		return Action{}, ErrNoAction
	}
	a := plan.Actions[i]
	defer s.InvalidateReadCache()
	ts := now()
	err = s.tx(ctx, func(tx *sql.Tx) error {
		if status == StatusOpen {
			if _, err := tx.ExecContext(ctx, `DELETE FROM action_decisions WHERE action_id=?`, actionID); err != nil {
				return err
			}
		} else {
			// La pression notée est celle du geste sans décision : une décision qui tient le
			// rend non urgent, ce n'est pas ce qu'il est.
			urgent, exploited, level := a.pressure()
			urgent = urgent || a.urgentBefore
			if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO action_decisions(action_id, status, note, until, vulns, fixes, urgent, exploited, level, decided_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, actionID, status, note, untilS, a.fingerprint(), a.Fixes, urgent, exploited, level, ts); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO action_decision_log(action_id, title, status, note, until, at) VALUES (?, ?, ?, ?, ?, ?)`,
			actionID, a.Title, status, note, untilS, ts)
		return err
	})
	return a, err
}

// actionDecisions lit les décisions enregistrées.
func (s *Store) actionDecisions(ctx context.Context) (map[string]decisionRow, error) {
	out := map[string]decisionRow{}
	err := s.each(ctx, `SELECT action_id, status, note, until, vulns, fixes, urgent, exploited, level, decided_at FROM action_decisions`, func(r *sql.Rows) error {
		var id, until, at string
		var d decisionRow
		if err := r.Scan(&id, &d.Status, &d.Note, &until, &d.vulns, &d.fixes, &d.urgent, &d.exploited, &d.level, &at); err != nil {
			return err
		}
		d.Until, d.DecidedAt = ParseTime(until), ParseTime(at)
		out[id] = d
		return nil
	})
	return out, err
}

// applyDecision pose la décision sur le geste, et dit si elle tient. Une décision qui tient
// retire le geste des urgents ; urgentBefore garde ce qu'il était.
func (a *Action) applyDecision(d decisionRow, now time.Time) bool {
	dec := d.ActionDecision
	dec.Changed = d.vulns != a.fingerprint()
	urgent, exploited, level := a.pressure()
	switch {
	case dec.Status == StatusPostponed && !dec.Until.After(now):
		dec.Lapsed, dec.Why = true, "report échu"
	case urgent && !d.urgent:
		dec.Lapsed, dec.Why = true, "devenu urgent depuis la décision"
	case exploited > d.exploited:
		dec.Lapsed, dec.Why = true, "une faille de plus exploitée en vrai depuis la décision"
	case level > d.level:
		dec.Lapsed, dec.Why = true, "plus prioritaire depuis la décision"
	}
	a.Decision = &dec
	if dec.Lapsed {
		return false
	}
	a.urgentBefore, a.Urgent = a.Urgent, false
	return true
}
