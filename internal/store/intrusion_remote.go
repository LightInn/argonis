package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/update"
)

// Passages venus d'ailleurs : un secondaire contrôle sa machine et envoie le passage au
// principal, qui le range comme le sien (RecordIntrusionPass). Ses alertes partent du
// collecteur, le seul à les envoyer : le serveur du lien les met en file
// (QueueIntrusionAlert), le collecteur les prend à son tour suivant (TakeIntrusionAlerts).

const intrusionQueueSchema = `
CREATE TABLE IF NOT EXISTS intrusion_alert_queue (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	node TEXT NOT NULL,
	first INTEGER NOT NULL DEFAULT 0,
	signals TEXT NOT NULL
);
`

// RecordIntrusionPass range un passage du contrôle d'intrusion de la machine node (la sienne
// ou celle d'un secondaire) : ses observations dans la référence et les signaux, puis le
// passage lui-même. Il rend les signaux apparus et le passage enregistré.
func (s *Store) RecordIntrusionPass(ctx context.Context, node string, rep report.Intrusion, now time.Time) ([]IntrusionSignal, IntrusionRun, error) {
	run := IntrusionRun{
		Node: node, StartedAt: rep.StartedAt, FinishedAt: rep.FinishedAt, OK: len(rep.Ran) > 0,
		Incomplete: rep.Incomplete, Unreadable: rep.Unreadable, Unavailable: rep.Unavailable, Skipped: rep.Skipped,
		Files: rep.Files, Bytes: rep.Bytes, CPUms: rep.CPUms,
	}
	var fresh []IntrusionSignal
	var err error
	switch {
	case len(rep.Ran) > 0:
		obs := make([]IntrusionObs, len(rep.Observations))
		for i, o := range rep.Observations {
			obs[i] = IntrusionObs{
				Check: o.Check, Key: o.Key, Kind: o.Kind, Severity: o.Severity, Title: o.Title, Detail: o.Detail,
				Fingerprint: o.Fingerprint, Path: o.Path, Size: o.Size, ModTime: o.ModTime,
				Expected: o.Expected, Reason: o.Reason, Package: o.Package, Inert: o.Inert, Since: o.Since,
				Program: o.Program, Settles: o.Settles,
			}
		}
		if fresh, err = s.RecordIntrusionScoped(ctx, node, rep.Ran, rep.Scopes, obs, now); err != nil {
			run.OK, run.Message = false, "enregistrement impossible : "+err.Error()
		} else if n := len(rep.Unreadable); n > 0 {
			run.Message = strconv.Itoa(n) + " contrôle impossible"
			if n > 1 {
				run.Message = strconv.Itoa(n) + " contrôles impossibles"
			}
		}
	case len(rep.Skipped) > 0:
		run.Message = "passage interrompu avant le premier contrôle"
	default:
		run.Message = "aucun contrôle n'a pu s'exécuter : machine injoignable ?"
	}
	if serr := s.SaveIntrusionRun(ctx, run); serr != nil && err == nil {
		err = serr
	}
	return fresh, run, err
}

// QueuedIntrusionAlert : les signaux d'un passage reçu d'un secondaire, que le collecteur
// doit annoncer. First : premier passage de la machine (sa mise en route).
type QueuedIntrusionAlert struct {
	Node    string
	First   bool
	Signals []IntrusionSignal
}

// queuedSignal : ce qu'une alerte dit d'un signal (voir collector.intrusionAlert).
type queuedSignal struct {
	ID       int64  `json:"id"`
	Check    string `json:"check"`
	Key      string `json:"key"`
	Change   string `json:"change"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Path     string `json:"path,omitempty"`
}

// QueueIntrusionAlert met en file les signaux apparus au passage d'un secondaire (rien s'il
// n'y en a pas).
func (s *Store) QueueIntrusionAlert(ctx context.Context, node string, first bool, fresh []IntrusionSignal) error {
	if len(fresh) == 0 {
		return nil
	}
	q := make([]queuedSignal, len(fresh))
	for i, g := range fresh {
		q[i] = queuedSignal{g.ID, g.Check, g.Key, g.Change, g.Severity, g.Title, g.Path}
	}
	b, _ := json.Marshal(q) // des chaînes et des entiers : ne peut pas échouer
	_, err := s.exec(ctx, `INSERT INTO intrusion_alert_queue(node, first, signals) VALUES(?,?,?)`, node, b2i(first), string(b))
	return err
}

// TakeIntrusionAlerts rend et retire les alertes en file, dans l'ordre d'arrivée.
func (s *Store) TakeIntrusionAlerts(ctx context.Context) ([]QueuedIntrusionAlert, error) {
	var out []QueuedIntrusionAlert
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var last int64
		if err := eachRow(ctx, tx, func(rs *sql.Rows) error {
			var a QueuedIntrusionAlert
			var first int
			var sigs string
			if err := rs.Scan(&last, &a.Node, &first, &sigs); err != nil {
				return err
			}
			a.First = first == 1
			var q []queuedSignal
			if err := json.Unmarshal([]byte(sigs), &q); err != nil {
				return fmt.Errorf("alerte en file illisible : %w", err)
			}
			for _, g := range q {
				a.Signals = append(a.Signals, IntrusionSignal{
					ID: g.ID, Node: a.Node, Check: g.Check, Key: g.Key, Change: g.Change,
					Severity: g.Severity, Title: g.Title, Path: g.Path, Status: StatusOpen,
				})
			}
			out = append(out, a)
			return nil
		}, `SELECT id, node, first, signals FROM intrusion_alert_queue ORDER BY id`); err != nil {
			return err
		}
		if len(out) == 0 {
			return nil
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM intrusion_alert_queue WHERE id <= ?`, last)
		return err
	})
	return out, err
}

// withUncontrolled ajoute aux machines contrôlées les secondaires qui ne l'ont jamais été.
func (s *Store) withUncontrolled(ctx context.Context, out []IntrusionNode) ([]IntrusionNode, error) {
	have := make(map[string]bool, len(out))
	for _, n := range out {
		have[n.Node] = true
	}
	more, err := s.uncontrolled(ctx, have)
	if err != nil || len(more) == 0 {
		return out, err
	}
	out = append(out, more...)
	slices.SortFunc(out, func(a, b IntrusionNode) int { return cmp.Compare(a.Node, b.Node) })
	return out, nil
}

// uncontrolled : les secondaires (actifs) dont aucun passage du contrôle d'intrusion n'est
// arrivé, et pourquoi : sans cela, une machine de la flotte serait absente de l'état des
// intrusions, ce qui se lirait comme « rien à signaler ». have : les machines déjà listées.
//
// Un secondaire qui lit tout un cluster depuis un pod (le chart : kube_coverage sans nœud)
// n'est pas une machine : il n'envoie jamais de contrôle d'intrusion, par construction. Il
// n'est donc pas listé ; le contrôle vise les machines, et ses nœuds le sont s'ils ont Argonis.
func (s *Store) uncontrolled(ctx context.Context, have map[string]bool) ([]IntrusionNode, error) {
	var primary string
	if err := s.db.QueryRowContext(ctx, `SELECT version FROM nodes WHERE role=? ORDER BY name LIMIT 1`, RolePrimary).Scan(&primary); err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	var out []IntrusionNode
	err := eachRow(ctx, s.db, func(rs *sql.Rows) error {
		var name, version, followErr string
		if err := rs.Scan(&name, &version, &followErr); err != nil {
			return err
		}
		if !have[name] {
			out = append(out, IntrusionNode{Node: name, Uncontrolled: uncontrolledReason(version, primary, followErr)})
		}
		return nil
	}, `SELECT name, version, follow_error FROM nodes WHERE role=? AND revoked=0
	AND name NOT IN (SELECT reporter FROM kube_coverage WHERE node = '') ORDER BY name`, RoleSecondary)
	return out, err
}

// uncontrolledReason dit pourquoi un secondaire n'a envoyé aucun contrôle d'intrusion. followErr :
// pourquoi il n'a pas pu suivre la version du principal (Node.FollowError).
func uncontrolledReason(version, primary, followErr string) string {
	if version != "" && primary != "" && update.Newer(version, primary) {
		old := "secondaire en " + version + ", plus ancien que le principal (" + primary + ") : il n'envoie pas son contrôle d'intrusion"
		if followErr != "" {
			return old + " ; il n'a pas pu suivre le principal (" + followErr + ") : sudo argonis update sur la machine"
		}
		return old + " ; il suit seul le principal à son prochain échange avec lui, ou tout de suite : sudo argonis update sur la machine"
	}
	return "aucun contrôle d'intrusion reçu de ce secondaire : son premier passage n'est pas encore arrivé, " +
		"ou il est coupé sur la machine (ARGONIS_INTRUSION_INTERVAL=0)"
}
