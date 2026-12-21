package store

import (
	"context"
	"database/sql"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/relevance"
)

// Les décisions sur un geste entier.
//
// Le suivi d'une faille porte sur un couple cible + faille ; un geste (« Migrer MongoDB 5.0 »,
// une reconstruction qui corrige 50 failles) se décide d'un coup : en cours, reporté jusqu'au,
// risque accepté avec sa raison. La décision vaut pour le geste tel qu'il était ce jour-là : elle
// garde la liste de ses failles, celles qui étaient exploitées en vrai, celles qui étaient
// pertinentes et urgentes, ses cibles exposées et sa pression (urgent, niveau de priorité). Elle
// tombe d'elle-même dès que le geste n'est plus celui qu'on a décidé : une faille y entre, une de
// ses failles devient exploitée en vrai ou urgente, une de ses cibles devient exposée, il devient
// urgent ou monte de niveau ; ou à la fin d'un report.
// Qu'une faille en sorte ne la fait pas tomber (Changed). Tant qu'elle tient, le geste sort des
// urgents, des alertes et des comptes de ce qu'il y a à faire, et reste listé à part, replié.
// Ses failles ne changent pas de statut : rien n'est masqué.

const actionDecisionSchema = `
CREATE TABLE IF NOT EXISTS action_decisions (
	action_id TEXT PRIMARY KEY,
	status TEXT NOT NULL,
	note TEXT NOT NULL DEFAULT '',
	until TEXT NOT NULL DEFAULT '',
	vulns TEXT NOT NULL DEFAULT '',
	kev TEXT NOT NULL DEFAULT '',
	urgent_vulns TEXT NOT NULL DEFAULT '',
	exposed TEXT NOT NULL DEFAULT '',
	urgent INTEGER NOT NULL DEFAULT 0,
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
	DecidedBy string // qui l'a prise (voir WithActor ; "" : avant v0.20, ou inconnu)
	// Changed : des failles du geste ont disparu depuis la décision (corrigées ailleurs, avis
	// retiré) ; la décision tient.
	Changed bool
	// Lapsed : la décision ne tient plus (le geste a changé ou est plus pressant, report échu) ;
	// le geste compte de nouveau. Why dit pourquoi.
	Lapsed bool
	Why    string
}

// decisionRow : une décision enregistrée et ce qu'était le geste ce jour-là.
type decisionRow struct {
	ActionDecision

	// ses failles, celles exploitées, celles pertinentes et urgentes, ses cibles exposées
	vulns, kev, urgentVulns, exposed map[string]bool
	level                            int
	urgent                           bool
	target                           string // geste d'une distribution : la version visée ce jour-là
}

// Decided dit si une décision tient sur le geste (il sort des urgents et des comptes).
func (a *Action) Decided() bool { return a.Decision != nil && !a.Decision.Lapsed }

// Silences dit si la décision qui tient sur le geste tait le constat (pas d'alerte) : seulement
// pour une faille que le geste corrigeait le jour de la décision.
func (a *Action) Silences(f *Finding) bool {
	return a.Decided() && a.decidedVulns[f.VulnID]
}

// notePressure garde ce qui fera tomber une décision sur le geste : ses failles exploitées en
// vrai, celles pertinentes et urgentes, et ses cibles exposées.
func (x *actAcc) notePressure(f *Finding) {
	if f.KEV {
		x.kevs = addKey(x.kevs, f.VulnID)
	}
	if f.Relevance == relevance.Relevant && f.Priority >= 70 {
		x.urgent = addKey(x.urgent, f.VulnID)
	}
	if f.Exposed {
		x.exposed = addKey(x.exposed, f.TargetID)
	}
}

// addKey ajoute k à l'ensemble, créé au premier besoin.
func addKey(set map[string]bool, k string) map[string]bool {
	if set == nil {
		set = map[string]bool{}
	}
	set[k] = true
	return set
}

// lines : les clés d'un ensemble, triées, une par ligne (ce que garde la décision).
func lines(set map[string]bool) string {
	return strings.Join(slices.Sorted(maps.Keys(set)), "\n")
}

// lineSet relit un ensemble écrit par lines.
func lineSet(s string) map[string]bool {
	out := make(map[string]bool, strings.Count(s, "\n")+1)
	for v := range strings.SplitSeq(s, "\n") {
		if v != "" {
			out[v] = true
		}
	}
	return out
}

// firstNew : la première clé de now (triée) absente de before ("" : aucune). Seules les clés
// comptent : a.fixed range une faille non pertinente sous false, elle est bien dans le geste.
func firstNew(now, before map[string]bool) string {
	for _, k := range slices.Sorted(maps.Keys(now)) {
		if _, ok := before[k]; !ok {
			return k
		}
	}
	return ""
}

// targetName : le nom d'une cible du geste, pour dire pourquoi une décision tombe.
func (a *Action) targetName(id string) string {
	for _, t := range a.Targets {
		if t.ID == id {
			return t.Name
		}
	}
	return id
}

// ErrNoAction : le geste n'est pas (ou plus) dans le plan.
var ErrNoAction = fmt.Errorf("%w : geste inconnu ou déjà fait", ErrInvalid)

// SetActionDecision décide d'un geste du plan : en cours, reporté jusqu'à until, risque accepté
// (avec sa raison), ou « open » pour retirer la décision. Le geste doit être dans le plan : on
// garde ce qu'il est aujourd'hui pour savoir s'il devient plus pressant. Chaque décision est
// gardée dans l'historique. Un geste « expose » se dit aussi faux positif (avec sa raison) :
// c'est la décision « pas exposée » de sa cible (exposure_decision.go) ; « open » la retire.
func (s *Store) SetActionDecision(ctx context.Context, actionID, status, note string, until time.Time) (Action, error) {
	note = strings.TrimSpace(note)
	if len(note) > 1000 {
		note = note[:1000]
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
	if status == StatusFalsePositive {
		err := s.notExposedGesture(ctx, &a, note)
		return a, err
	}
	defer s.InvalidateReadCache()
	err = s.tx(ctx, func(tx *sql.Tx) error { return writeActionDecision(ctx, tx, &a, status, note, untilS) })
	return a, err
}

// writeActionDecision enregistre la décision sur le geste a (status « open » : la retire, avec la
// décision « pas exposée » de sa cible pour un geste « expose »), avec son auteur, et la garde
// dans l'historique.
func writeActionDecision(ctx context.Context, tx *sql.Tx, a *Action, status, note, untilS string) error {
	actionID, ts := a.ID, now()
	by, err := actorLabel(ctx, tx)
	if err != nil {
		return err
	}
	if status == StatusOpen {
		if err := dropActionDecision(ctx, tx, a); err != nil {
			return err
		}
	} else {
		// L'urgence notée est celle du geste sans décision : une décision qui tient le rend
		// non urgent, ce n'est pas ce qu'il est.
		urgent := a.Urgent || a.urgentBefore
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO action_decisions(action_id, status, note, until, vulns, kev, urgent_vulns, exposed, urgent, level, decided_at, decided_by, target)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, actionID, status, note, untilS, lines(a.fixed), lines(a.kevs), lines(a.urgentVulns), lines(a.exposedTargets),
			urgent, levelRank(PriorityLevel(a.Priority)), ts, by, a.distroTarget); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO action_decision_log(action_id, title, status, note, until, at, decided_by) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		actionID, a.Title, status, note, untilS, ts, by)
	return err
}

// dropActionDecision retire la décision du geste a et, sur un geste « expose », la décision
// « pas exposée » de sa cible.
func dropActionDecision(ctx context.Context, tx *sql.Tx, a *Action) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM action_decisions WHERE action_id=?`, a.ID); err != nil {
		return err
	}
	if a.Kind != ActExpose || len(a.Targets) != 1 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM exposure_decisions WHERE target_id=?`, a.Targets[0].ID)
	return err
}

// decide pose sur le geste a sa décision, ou à défaut la décision « pas exposée » de sa cible
// (geste « expose ») ; vrai si l'une tient.
func decide(a *Action, x *actAcc, decisions map[string]decisionRow, now time.Time) bool {
	if d, ok := decisions[a.ID]; ok {
		return a.applyDecision(d, now)
	}
	return x.exp != nil && x.exp.t.NotExposed != nil && a.applyExposureDecision(x.exp.t.NotExposed)
}

// actionDecisions lit les décisions enregistrées.
func (s *Store) actionDecisions(ctx context.Context) (map[string]decisionRow, error) {
	out := map[string]decisionRow{}
	err := s.each(ctx, `SELECT action_id, status, note, until, vulns, kev, urgent_vulns, exposed, urgent, level, decided_at, decided_by, target FROM action_decisions`, func(r *sql.Rows) error {
		var id, until, at, vulns, kev, urgentVulns, exposed string
		var d decisionRow
		if err := r.Scan(&id, &d.Status, &d.Note, &until, &vulns, &kev, &urgentVulns, &exposed, &d.urgent, &d.level, &at, &d.DecidedBy, &d.target); err != nil {
			return err
		}
		d.Until, d.DecidedAt = ParseTime(until), ParseTime(at)
		d.vulns, d.kev, d.urgentVulns, d.exposed = lineSet(vulns), lineSet(kev), lineSet(urgentVulns), lineSet(exposed)
		out[id] = d
		return nil
	})
	return out, err
}

// applyDecision pose la décision sur le geste, et dit si elle tient. Une décision qui tient
// retire le geste des urgents ; urgentBefore garde ce qu'il était.
func (a *Action) applyDecision(d decisionRow, now time.Time) bool {
	dec := d.ActionDecision
	// Les mêmes failles des deux côtés : celles gardées (toutes, pertinentes ou non) et les clés
	// de a.fixed ; une faille entrée fait tomber la décision (lapse), une sortie la dit changée.
	dec.Changed = firstNew(d.vulns, a.fixed) != ""
	dec.Why = lapse(a, &d, now)
	dec.Lapsed = dec.Why != ""
	a.Decision = &dec
	if dec.Lapsed {
		return false
	}
	a.urgentBefore, a.Urgent, a.decidedVulns = a.Urgent, false, d.vulns
	return true
}

// lapse dit pourquoi la décision ne tient plus ("" : elle tient).
func lapse(a *Action, d *decisionRow, now time.Time) string {
	if d.Status == StatusPostponed && !d.Until.After(now) {
		return "report échu"
	}
	if v := firstNew(a.fixed, d.vulns); v != "" {
		return v + " est entrée dans le geste depuis la décision"
	}
	if d.target != "" && a.distroTarget != "" && a.distroTarget != d.target {
		return a.distroTarget + " est publiée depuis la décision"
	}
	if v := firstNew(a.kevs, d.kev); v != "" {
		return v + " est exploitée en vrai depuis la décision"
	}
	if v := firstNew(a.urgentVulns, d.urgentVulns); v != "" {
		return v + " est devenue urgente depuis la décision"
	}
	if t := firstNew(a.exposedTargets, d.exposed); t != "" {
		return a.targetName(t) + " est exposée depuis la décision"
	}
	if a.Urgent && !d.urgent {
		return "devenu urgent depuis la décision"
	}
	if levelRank(PriorityLevel(a.Priority)) > d.level {
		return "plus prioritaire depuis la décision"
	}
	return ""
}
