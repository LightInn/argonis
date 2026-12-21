package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Revérification d'un geste : « c'est fait, vérifie ». Le dashboard demande l'analyse des
// seules cibles du geste : une demande « target:<id> » par cible du principal (le collecteur
// relit ces cibles et rien d'autre), une tâche « scan » par secondaire concerné. Une fois
// tout relu puis rapproché, la revérification est close ; le dashboard compare alors les
// failles que le geste corrigeait à la demande avec celles qu'il corrige encore.
const recheckSchema = `
CREATE TABLE IF NOT EXISTS rechecks (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	action_id TEXT NOT NULL,
	title TEXT NOT NULL,
	vulns TEXT NOT NULL DEFAULT '',     -- failles corrigées par le geste à la demande, une par ligne
	requested_at TEXT NOT NULL,
	local INTEGER NOT NULL DEFAULT 0,   -- cibles du principal : 1 à relire, 2 prises par le collecteur, 0 relues
	tasks TEXT NOT NULL DEFAULT '',     -- tâches « scan » des secondaires (identifiants, séparés par des virgules)
	done_at TEXT NOT NULL DEFAULT '',
	message TEXT NOT NULL DEFAULT ''    -- ce qui n'a pas pu être relu
);
CREATE INDEX IF NOT EXISTS rechecks_action ON rechecks(action_id, id);
`

// scanTargetPrefix : genre d'une demande d'analyse d'une seule cible (scan_requests).
const scanTargetPrefix = "target:"

// États de la partie locale d'une revérification (colonne local).
const (
	recheckLocalNone  = 0 // rien à relire sur le principal, ou relu
	recheckLocalAsked = 1 // demandes déposées
	recheckLocalTaken = 2 // demandes prises par le collecteur, analyse en cours
)

// RecheckKeep : une revérification close reste affichée ce temps-là.
const RecheckKeep = 24 * time.Hour

// Recheck est une revérification demandée pour un geste.
type Recheck struct {
	ID          int64
	ActionID    string
	Title       string
	Vulns       []string // failles que le geste corrigeait à la demande
	RequestedAt time.Time
	DoneAt      time.Time // zéro tant que l'analyse n'est pas finie
	Message     string    // ce qui n'a pas pu être relu (secondaire muet, analyse en échec)
}

// Done dit si la revérification est close.
func (r Recheck) Done() bool { return !r.DoneAt.IsZero() }

// Remaining compte, parmi les failles revérifiées, celles que le geste corrige encore, tel
// que le plan actuel le décrit (a). a nil : le geste a disparu du plan, il n'en reste aucune.
func (r Recheck) Remaining(a *Action) int {
	if a == nil {
		return 0
	}
	n := 0
	for _, v := range r.Vulns {
		// Toutes les failles du geste, pertinentes ou non (Corrects ne dit vrai que des premières).
		if _, ok := a.fixed[v]; ok {
			n++
		}
	}
	return n
}

// ErrRecheckNotFound : le geste n'est plus dans le plan (déjà corrigé, ou plan recalculé).
var ErrRecheckNotFound = errors.New("geste introuvable dans le plan actuel : rechargez la page")

// RequestRecheck demande la revérification d'un geste du plan. Une revérification encore en
// cours pour ce geste est rendue telle quelle, sans nouvelle demande.
func (s *Store) RequestRecheck(ctx context.Context, actionID string) (Recheck, error) {
	plan, err := s.Actions(ctx, "", "")
	if err != nil {
		return Recheck{}, err
	}
	i := slices.IndexFunc(plan.Actions, func(a Action) bool { return a.ID == actionID })
	if i < 0 {
		return Recheck{}, ErrRecheckNotFound
	}
	a := &plan.Actions[i]
	var ids []string
	for _, t := range a.Targets {
		ids = append(ids, t.IDs()...)
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	r := Recheck{ActionID: a.ID, Title: a.Title, Vulns: a.Fixed(), RequestedAt: time.Now().UTC().Truncate(time.Second)}
	err = s.tx(ctx, func(tx *sql.Tx) error {
		if cur, ok, err := pendingRecheck(ctx, tx, actionID); err != nil || ok {
			r = cur
			return err
		}
		return insertRecheck(ctx, tx, &r, ids)
	})
	return r, err
}

// pendingRecheck : la revérification en cours pour ce geste, s'il y en a une.
func pendingRecheck(ctx context.Context, tx *sql.Tx, actionID string) (Recheck, bool, error) {
	rs, err := scanRechecks(ctx, tx, `WHERE action_id=? AND done_at='' ORDER BY id DESC LIMIT 1`, actionID)
	if err != nil || len(rs) == 0 {
		return Recheck{}, false, err
	}
	return rs[0], true, nil
}

// insertRecheck dépose les demandes d'analyse des cibles ids et enregistre la revérification.
func insertRecheck(ctx context.Context, tx *sql.Tx, r *Recheck, ids []string) error {
	if err := expireTasks(ctx, tx); err != nil {
		return err
	}
	local, secondaries, err := targetNodes(ctx, tx, ids)
	if err != nil {
		return err
	}
	ts := r.RequestedAt.Format(time.RFC3339)
	for _, id := range local {
		if _, err := tx.ExecContext(ctx, `INSERT INTO scan_requests(requested_at, kind) VALUES (?, ?)`, ts, scanTargetPrefix+id); err != nil {
			return err
		}
	}
	var tasks, problems []string
	for _, node := range secondaries {
		id, err := requestNodeTask(ctx, tx, node, TaskScan)
		if errors.Is(err, ErrUnknownTask) {
			problems = append(problems, node+" ne peut pas être relu (secondaire retiré ou révoqué)")
			continue
		}
		if err != nil {
			return err
		}
		tasks = append(tasks, strconv.FormatInt(id, 10))
	}
	r.Message = strings.Join(problems, " ; ")
	state, done := recheckLocalNone, ""
	if len(local) > 0 {
		state = recheckLocalAsked
	}
	if len(local) == 0 && len(tasks) == 0 {
		done = ts // rien à relire : close d'entrée, le message dit pourquoi
		r.DoneAt = r.RequestedAt
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO rechecks(action_id, title, vulns, requested_at, local, tasks, done_at, message) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ActionID, r.Title, strings.Join(r.Vulns, "\n"), ts, state, strings.Join(tasks, ","), done, r.Message)
	if err != nil {
		return err
	}
	r.ID, err = res.LastInsertId()
	if err != nil {
		return err
	}
	// Une semaine d'historique suffit : seule la dernière de chaque geste est affichée.
	_, err = tx.ExecContext(ctx, `DELETE FROM rechecks WHERE done_at != '' AND done_at < ?`, time.Now().UTC().AddDate(0, 0, -7).Format(time.RFC3339))
	return err
}

// targetNodes répartit des cibles : celles du principal (et de ses machines), relues par le
// collecteur, et les secondaires qui portent les autres.
func targetNodes(ctx context.Context, tx *sql.Tx, ids []string) (local, secondaries []string, err error) {
	for _, id := range ids {
		var node, role string
		err := tx.QueryRowContext(ctx, `SELECT t.node, COALESCE(n.role, '') FROM targets t LEFT JOIN nodes n ON n.name = t.node WHERE t.id=?`, id).Scan(&node, &role)
		if errors.Is(err, sql.ErrNoRows) {
			continue // cible oubliée depuis le calcul du plan
		}
		if err != nil {
			return nil, nil, err
		}
		if role == RoleSecondary {
			if !slices.Contains(secondaries, node) {
				secondaries = append(secondaries, node)
			}
			continue
		}
		local = append(local, id)
	}
	return local, secondaries, nil
}

// TakeTargetScans consomme les demandes d'analyse de cibles (collecteur) et rend les cibles à
// relire. Les revérifications qui les attendaient passent « prises » : FinishRechecks les
// close à la fin de l'analyse qui suit.
func (s *Store) TakeTargetScans(ctx context.Context) ([]string, error) {
	var ids []string
	err := s.tx(ctx, func(tx *sql.Tx) error {
		ids = ids[:0]
		err := eachRow(ctx, tx, func(rows *sql.Rows) error {
			var kind string
			if err := rows.Scan(&kind); err != nil {
				return err
			}
			ids = append(ids, strings.TrimPrefix(kind, scanTargetPrefix))
			return nil
		}, `SELECT DISTINCT kind FROM scan_requests WHERE kind LIKE 'target:%' ORDER BY kind`)
		if err != nil || len(ids) == 0 {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM scan_requests WHERE kind LIKE 'target:%'`); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE rechecks SET local=? WHERE local=? AND done_at=''`, recheckLocalTaken, recheckLocalAsked)
		return err
	})
	return ids, err
}

// FinishRechecks close ce que l'analyse partie à started a relu (collecteur, après chaque
// analyse) : la partie locale des revérifications prises avant elle, et les tâches des
// secondaires finies avant son départ (leur inventaire, reçu avant la fin de la tâche, est
// donc dans ce rapprochement). runErr non nul : l'analyse a échoué, les revérifications
// prises sont closes avec l'erreur plutôt que d'attendre sans fin.
func (s *Store) FinishRechecks(ctx context.Context, started time.Time, runErr error) error {
	start := started.UTC().Format(time.RFC3339)
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := expireTasks(ctx, tx); err != nil {
			return err
		}
		if runErr != nil {
			_, err := tx.ExecContext(ctx, `UPDATE rechecks SET local=?, done_at=?, message=? WHERE local=? AND done_at=''`,
				recheckLocalNone, now(), "analyse en échec : "+clipMessage(runErr.Error()), recheckLocalTaken)
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE rechecks SET local=? WHERE local=? AND done_at=''`, recheckLocalNone, recheckLocalTaken); err != nil {
			return err
		}
		return closeRelaid(ctx, tx, start)
	})
}

// closeRelaid close les revérifications dont il ne restait que les secondaires à attendre,
// quand toutes leurs tâches ont fini avant start.
func closeRelaid(ctx context.Context, tx *sql.Tx, start string) error {
	rs, err := scanRechecksTasks(ctx, tx)
	if err != nil {
		return err
	}
	for _, r := range rs {
		done, msg, err := tasksDone(ctx, tx, r.tasks, start)
		if err != nil {
			return err
		}
		if !done {
			continue
		}
		msg = strings.Join(slices.DeleteFunc([]string{r.message, msg}, func(m string) bool { return m == "" }), " ; ")
		if _, err := tx.ExecContext(ctx, `UPDATE rechecks SET done_at=?, message=? WHERE id=?`, now(), msg, r.id); err != nil {
			return err
		}
	}
	return nil
}

type recheckTasks struct {
	id             int64
	tasks, message string
}

// scanRechecksTasks : les revérifications dont il ne reste que les secondaires à attendre.
func scanRechecksTasks(ctx context.Context, tx *sql.Tx) ([]recheckTasks, error) {
	var out []recheckTasks
	err := eachRow(ctx, tx, func(rows *sql.Rows) error {
		var r recheckTasks
		if err := rows.Scan(&r.id, &r.tasks, &r.message); err != nil {
			return err
		}
		out = append(out, r)
		return nil
	}, `SELECT id, tasks, message FROM rechecks WHERE done_at='' AND local=?`, recheckLocalNone)
	return out, err
}

// tasksDone dit si toutes les tâches de la liste sont finies avant start, et rend ce qu'en
// disent celles qui ont échoué.
func tasksDone(ctx context.Context, tx *sql.Tx, list, start string) (bool, string, error) {
	var problems []string
	for _, f := range strings.Split(list, ",") {
		if f == "" {
			continue
		}
		var node, status, doneAt, msg string
		err := tx.QueryRowContext(ctx, `SELECT node, status, done_at, message FROM node_tasks WHERE id=?`, f).Scan(&node, &status, &doneAt, &msg)
		if errors.Is(err, sql.ErrNoRows) {
			continue // tâche oubliée (historique d'un mois) : plus rien à attendre
		}
		if err != nil {
			return false, "", err
		}
		if status == TaskPending || status == TaskRunning || doneAt >= start {
			return false, "", nil
		}
		if status != TaskOK {
			problems = append(problems, fmt.Sprintf("%s non relu : %s", node, msg))
		}
	}
	return true, strings.Join(problems, " ; "), nil
}

func clipMessage(m string) string {
	if len(m) > 500 {
		return m[:500] + "…"
	}
	return m
}

// Rechecks rend la dernière revérification de chaque geste, en cours ou close depuis moins de
// RecheckKeep.
func (s *Store) Rechecks(ctx context.Context) (map[string]Recheck, error) {
	since := time.Now().UTC().Add(-RecheckKeep).Format(time.RFC3339)
	rs, err := scanRechecks(ctx, s.db, `WHERE id IN (SELECT MAX(id) FROM rechecks GROUP BY action_id) AND (done_at='' OR done_at >= ?)`, since)
	if err != nil {
		return nil, err
	}
	out := make(map[string]Recheck, len(rs))
	for _, r := range rs {
		out[r.ActionID] = r
	}
	return out, nil
}

func scanRechecks(ctx context.Context, q querier, where string, args ...any) ([]Recheck, error) {
	var out []Recheck
	err := eachRow(ctx, q, func(rows *sql.Rows) error {
		var r Recheck
		var vulns, req, done string
		if err := rows.Scan(&r.ID, &r.ActionID, &r.Title, &vulns, &req, &done, &r.Message); err != nil {
			return err
		}
		if vulns != "" {
			r.Vulns = strings.Split(vulns, "\n")
		}
		r.RequestedAt, r.DoneAt = ParseTime(req), ParseTime(done)
		out = append(out, r)
		return nil
	}, `SELECT id, action_id, title, vulns, requested_at, done_at, message FROM rechecks `+where, args...)
	return out, err
}

// TargetPlace : où relire une cible (machine, genre, nom).
type TargetPlace struct {
	ID, Node, Kind, Name string
}

// TargetPlaces rend la machine, le genre et le nom des cibles ids encore connues.
func (s *Store) TargetPlaces(ctx context.Context, ids []string) ([]TargetPlace, error) {
	var out []TargetPlace
	for _, id := range ids {
		var p TargetPlace
		err := s.db.QueryRowContext(ctx, `SELECT id, node, kind, name FROM targets WHERE id=?`, id).Scan(&p.ID, &p.Node, &p.Kind, &p.Name)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}
