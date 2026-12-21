package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Tâches qu'un principal peut demander à un secondaire. La liste est fermée : jamais de
// commande libre. Le secondaire vient les chercher (il n'ouvre aucun port) et peut couper
// ce pilotage (ARGONIS_REMOTE_CONTROL=false).
const (
	TaskScan    = "scan"    // inventaire envoyé tout de suite
	TaskRestart = "restart" // redémarrage du service argonis-secondary
	TaskUpdate  = "update"  // mise à jour vers la dernière release officielle, vérifiée par SHA-256
)

// TaskKinds liste les tâches possibles, dans l'ordre des boutons.
var TaskKinds = []string{TaskScan, TaskRestart, TaskUpdate}

// États d'une tâche.
const (
	TaskPending = "pending" // demandée, pas encore prise
	TaskRunning = "running" // prise par le secondaire
	TaskOK      = "ok"
	TaskError   = "error"
	TaskExpired = "expired" // le secondaire n'est pas venu la chercher à temps
)

// TaskTTL est le délai au-delà duquel une tâche non prise est abandonnée : un redémarrage
// demandé ne doit pas s'exécuter des heures plus tard, au retour d'une machine éteinte.
const TaskTTL = 10 * time.Minute

// taskRunTTL borne une tâche prise mais jamais conclue (secondaire coupé pendant l'inventaire).
const taskRunTTL = time.Hour

// NodeTask est une tâche demandée à un secondaire.
type NodeTask struct {
	ID          int64
	Node        string
	Kind        string
	RequestedAt time.Time
	TakenAt     time.Time
	DoneAt      time.Time
	Status      string
	Message     string
}

// Active dit si la tâche est en attente ou en cours.
func (t NodeTask) Active() bool { return t.Status == TaskPending || t.Status == TaskRunning }

// ErrUnknownTask : tâche hors de la liste fermée, ou machine qui ne peut pas la recevoir.
var ErrUnknownTask = errors.New("tâche inconnue")

func validTask(kind string) bool {
	for _, k := range TaskKinds {
		if k == kind {
			return true
		}
	}
	return false
}

// RequestNodeTask demande une tâche à un secondaire actif. Une tâche identique encore
// active n'est pas dupliquée.
func (s *Store) RequestNodeTask(ctx context.Context, node, kind string) (int64, error) {
	if !validTask(kind) {
		return 0, fmt.Errorf("%w : %q", ErrUnknownTask, kind)
	}
	var id int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if err := expireTasks(ctx, tx); err != nil {
			return err
		}
		var err error
		id, err = requestNodeTask(ctx, tx, node, kind)
		return err
	})
	return id, err
}

// requestNodeTask : RequestNodeTask dans une transaction déjà ouverte (tâches expirées déjà closes).
func requestNodeTask(ctx context.Context, tx *sql.Tx, node, kind string) (int64, error) {
	var ok bool
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) > 0 FROM nodes WHERE name=? AND role=? AND revoked=0`, node, RoleSecondary).Scan(&ok); err != nil {
		return 0, err
	}
	if !ok {
		return 0, fmt.Errorf("%w : %s n'est pas un secondaire actif", ErrUnknownTask, node)
	}
	var id int64
	err := tx.QueryRowContext(ctx, `SELECT id FROM node_tasks WHERE node=? AND kind=? AND status IN (?, ?) ORDER BY id DESC LIMIT 1`,
		node, kind, TaskPending, TaskRunning).Scan(&id)
	if err == nil || !errors.Is(err, sql.ErrNoRows) {
		return id, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO node_tasks(node, kind, requested_at) VALUES (?, ?, ?)`, node, kind, now())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// expireTasks abandonne les tâches trop vieilles pour être encore attendues.
func expireTasks(ctx context.Context, tx *sql.Tx) error {
	t := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, `UPDATE node_tasks SET status=?, done_at=?, message=? WHERE status=? AND requested_at < ?`,
		TaskExpired, now(), "le secondaire n'est pas venu chercher la demande", TaskPending, t.Add(-TaskTTL).Format(time.RFC3339)); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE node_tasks SET status=?, done_at=?, message=? WHERE status=? AND taken_at < ?`,
		TaskError, now(), "aucune nouvelle du secondaire après la prise de la demande", TaskRunning, t.Add(-taskRunTTL).Format(time.RFC3339))
	if err != nil {
		return err
	}
	// Historique : un mois suffit, seule la dernière tâche de chaque machine est affichée.
	_, err = tx.ExecContext(ctx, `DELETE FROM node_tasks WHERE requested_at < ? AND status NOT IN (?, ?)`,
		t.AddDate(0, -1, 0).Format(time.RFC3339), TaskPending, TaskRunning)
	return err
}

// TakeNodeTask note le passage du secondaire et lui remet sa plus ancienne tâche en
// attente, désormais en cours. ok est faux s'il n'y a rien à faire.
func (s *Store) TakeNodeTask(ctx context.Context, node, version string) (NodeTask, bool, error) {
	var t NodeTask
	var found bool
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET last_poll=?, version=CASE WHEN ?='' THEN version ELSE ? END WHERE name=? AND revoked=0`,
			now(), version, version, node); err != nil {
			return err
		}
		if err := expireTasks(ctx, tx); err != nil {
			return err
		}
		var req string
		err := tx.QueryRowContext(ctx, `SELECT id, kind, requested_at FROM node_tasks WHERE node=? AND status=? ORDER BY id LIMIT 1`,
			node, TaskPending).Scan(&t.ID, &t.Kind, &req)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE node_tasks SET status=?, taken_at=? WHERE id=?`, TaskRunning, now(), t.ID); err != nil {
			return err
		}
		t.Node, t.Status, t.RequestedAt, t.TakenAt, found = node, TaskRunning, ParseTime(req), time.Now().UTC(), true
		return nil
	})
	return t, found, err
}

// FinishNodeTask enregistre l'issue d'une tâche, rapportée par le secondaire à qui elle
// appartient (une autre machine ne peut pas conclure ses tâches).
func (s *Store) FinishNodeTask(ctx context.Context, node string, id int64, ok bool, msg string) error {
	if len(msg) > 2000 {
		msg = msg[:2000]
	}
	status := TaskOK
	if !ok {
		status = TaskError
	}
	res, err := s.exec(ctx, `UPDATE node_tasks SET status=?, done_at=?, message=? WHERE id=? AND node=? AND status IN (?, ?, ?)`,
		status, now(), msg, id, node, TaskRunning, TaskOK, TaskError)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// lastNodeTasks renvoie la dernière tâche de chaque machine.
func (s *Store) lastNodeTasks(ctx context.Context) (map[string]NodeTask, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, node, kind, requested_at, taken_at, done_at, status, message FROM node_tasks
		WHERE id IN (SELECT MAX(id) FROM node_tasks GROUP BY node)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]NodeTask{}
	for rows.Next() {
		var t NodeTask
		var req, taken, done string
		if err := rows.Scan(&t.ID, &t.Node, &t.Kind, &req, &taken, &done, &t.Status, &t.Message); err != nil {
			return nil, err
		}
		t.RequestedAt, t.TakenAt, t.DoneAt = ParseTime(req), ParseTime(taken), ParseTime(done)
		if t.Status == TaskPending && time.Since(t.RequestedAt) > TaskTTL { // pas encore marquée
			t.Status, t.Message = TaskExpired, "le secondaire n'est pas venu chercher la demande"
		}
		out[t.Node] = t
	}
	return out, rows.Err()
}
