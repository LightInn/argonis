package store

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Règle absolue écartée par l'utilisateur (acceptée, ou dite fausse) avec sa justification : elle
// entre dans la référence. Son signal est clos et garde qui, quand et pourquoi, avec l'empreinte
// de ce qui a été accepté (accepted_fp). Tant que la machine montre exactement cela, il le reste ;
// si l'élément change (options d'une clé, commande forcée retirée, autre gravité), le signal se
// rouvre. S'il disparaît, l'acceptation tombe avec lui : revenu, il se justifie de nouveau.

// ruleFingerprint : ce qu'une acceptation couvre, d'après une règle observée. Le contrôle donne
// son empreinte quand le détail ne dit pas tout, ou bouge seul (un nombre de connexions).
func ruleFingerprint(o IntrusionObs) string {
	h := sha256.Sum256([]byte(o.Severity + "\x00" + cmp.Or(o.Fingerprint, o.Detail)))
	return hex.EncodeToString(h[:16])
}

// ruleAcceptance : l'état d'une règle déjà connue.
type ruleAcceptance struct {
	id                   int64
	at, fp, detail, note string
}

// acceptedRules : les acceptations en vigueur d'un contrôle, par clé de règle.
func acceptedRules(ctx context.Context, tx *sql.Tx, node, check string) (map[string]ruleAcceptance, error) {
	out := map[string]ruleAcceptance{}
	err := eachRow(ctx, tx, func(rows *sql.Rows) error {
		var a ruleAcceptance
		var key string
		if err := rows.Scan(&a.id, &key, &a.at, &a.fp, &a.detail, &a.note); err != nil {
			return err
		}
		out[key] = a
		return nil
	}, `SELECT id, key, accepted_at, accepted_fp, detail, status_note FROM intrusion_signals
		WHERE node=? AND check_id=? AND change='rule' AND accepted_at!=''`, node, check)
	return out, err
}

// holds : l'acceptation couvre encore ce que montre la règle. Une acceptation d'avant les
// empreintes prend celle du premier passage qui la revoit.
func (a ruleAcceptance) holds(o IntrusionObs) bool {
	return a.fp == "" || a.fp == ruleFingerprint(o)
}

// keep garde la règle acceptée close, vue à ce passage.
func (a ruleAcceptance) keep(ctx context.Context, tx *sql.Tx, o IntrusionObs, now string) error {
	_, err := tx.ExecContext(ctx, `UPDATE intrusion_signals SET severity=?, title=?, detail=?, fp=?, path=?, last_seen=?, package=?, program=?, accepted_fp=? WHERE id=?`,
		o.Severity, o.Title, o.Detail, ruleFingerprint(o), o.Path, now, o.Package, o.Program, ruleFingerprint(o), a.id)
	return err
}

// reopened garde sur le signal rouvert pourquoi la règle acceptée revient, et ce qui en avait été dit.
func (a ruleAcceptance) reopened(ctx context.Context, tx *sql.Tx, o IntrusionObs) (string, error) {
	n := "a changé depuis son acceptation du " + parseTS(a.at).Format("02/01/2006") + " (« " + a.note + " »)"
	if a.detail != "" && a.detail != o.Detail {
		n += " ; avant : " + a.detail
	}
	_, err := tx.ExecContext(ctx, `UPDATE intrusion_signals SET status_note=? WHERE id=?`, n, a.id)
	return n, err
}

// dropAcceptances : ces éléments acceptés ne sont plus là ; revenus, ils seront de nouveau des signaux.
func dropAcceptances(ctx context.Context, tx *sql.Tx, gone map[string]ruleAcceptance, settled map[string]string, now string) error {
	for key, a := range gone {
		why := ""
		if r, ok := settled[key]; ok {
			why = "clos seul : " + r
		}
		if _, err := tx.ExecContext(ctx, `UPDATE intrusion_signals SET accepted_at='', accepted_fp='' WHERE id=?`, a.id); err != nil {
			return err
		}
		if err := closeSignal(ctx, tx, a.id, why, now); err != nil {
			return err
		}
	}
	return nil
}

// IntrusionTriage est une décision sur un signal. Everywhere l'applique aussi au même élément
// (même contrôle, même clé, même contenu) encore signalé sur les autres machines : la clé d'un
// serveur de sauvegarde se justifie une fois.
type IntrusionTriage struct {
	ID         int64
	Status     string
	Note       string
	Everywhere bool
}

// TriageIntrusion enregistre la décision de l'utilisateur sur un signal. « accepted » sur un
// signal d'état l'intègre à la référence et le clôt ; sur une règle, voir le haut du fichier.
func (s *Store) TriageIntrusion(ctx context.Context, id int64, status, note string, now time.Time) error {
	_, err := s.TriageIntrusions(ctx, IntrusionTriage{ID: id, Status: status, Note: note}, now)
	return err
}

// TriageIntrusions est TriageIntrusion, étendue au même élément des autres machines si la
// décision le demande. Rend les machines concernées, celle du signal en premier.
func (s *Store) TriageIntrusions(ctx context.Context, d IntrusionTriage, now time.Time) ([]string, error) {
	if !intrusionStatuses[d.Status] {
		return nil, fmt.Errorf("%w : statut %q", ErrInvalid, d.Status)
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	g, err := readTriaged(ctx, tx, d.ID)
	if err != nil {
		return nil, err
	}
	// Une règle absolue (second compte root, unité qui lance /tmp…) ne s'écarte pas d'un clic :
	// l'accepter ou la dire fausse demande une justification écrite.
	if g.change == ChangeRule && settlesRule(d.Status) && strings.TrimSpace(d.Note) == "" {
		return nil, fmt.Errorf("%w : une règle absolue ne s'accepte qu'avec une justification", ErrInvalid)
	}
	all := []triagedSignal{g}
	if d.Everywhere {
		same, err := sameElsewhere(ctx, tx, g)
		if err != nil {
			return nil, err
		}
		all = append(all, same...)
	}
	nodes := make([]string, 0, len(all))
	for _, x := range all {
		if err := x.decide(ctx, tx, d.Status, d.Note, now); err != nil {
			return nil, err
		}
		nodes = append(nodes, x.node)
	}
	return nodes, tx.Commit()
}

// settlesRule : ces décisions écartent une règle absolue.
func settlesRule(status string) bool {
	return status == StatusAccepted || status == StatusFalsePositive
}

func readTriaged(ctx context.Context, tx *sql.Tx, id int64) (triagedSignal, error) {
	g := triagedSignal{id: id}
	err := tx.QueryRowContext(ctx, `SELECT node,check_id,key,change,severity,fp,path,title,detail,reason,package,program,accepted_at FROM intrusion_signals WHERE id=?`, id).Scan(
		&g.node, &g.check, &g.key, &g.change, &g.severity, &g.fp, &g.path, &g.title, &g.detail, &g.reason, &g.pkg, &g.program, &g.acceptedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return g, fmt.Errorf("%w : signal %d introuvable", ErrInvalid, id)
	}
	return g, err
}

// sameElsewhere : le même élément, encore signalé et à traiter sur d'autres machines. Sans
// empreinte (signal d'avant elles, disparition), rien ne prouve que c'est le même : aucun.
func sameElsewhere(ctx context.Context, tx *sql.Tx, g triagedSignal) ([]triagedSignal, error) {
	if g.fp == "" {
		return nil, nil
	}
	var ids []int64
	err := eachRow(ctx, tx, func(rows *sql.Rows) error {
		var id int64
		err := rows.Scan(&id)
		ids = append(ids, id)
		return err
	}, `SELECT id FROM intrusion_signals WHERE check_id=? AND key=? AND change=? AND severity=? AND fp=? AND node!=? AND closed_at='' ORDER BY node`,
		g.check, g.key, g.change, g.severity, g.fp, g.node)
	if err != nil {
		return nil, err
	}
	out := make([]triagedSignal, 0, len(ids))
	for _, id := range ids {
		x, err := readTriaged(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, nil
}

// decide applique une décision à un signal.
func (g triagedSignal) decide(ctx context.Context, tx *sql.Tx, status, note string, now time.Time) error {
	by, err := actorLabel(ctx, tx)
	if err != nil {
		return err
	}
	closed, accepted, fp := "", "", ""
	switch {
	case g.change == ChangeRule && settlesRule(status):
		closed, accepted, fp = ts(now), ts(now), g.fp
	case g.change != ChangeRule && status == StatusAccepted:
		if err := g.intoBaseline(ctx, tx, now); err != nil {
			return err
		}
		closed = ts(now)
	}
	q, args := `UPDATE intrusion_signals SET status=?, status_note=?, decided_by=?, accepted_at=?, accepted_fp=?`,
		[]any{status, note, by, accepted, fp}
	// Seule une règle acceptée se rouvre : un écart accepté est entré dans la référence.
	if closed != "" || g.acceptedAt != "" {
		q += `, closed_at=?`
		args = append(args, closed)
	}
	if _, err = tx.ExecContext(ctx, q+` WHERE id=?`, append(args, g.id)...); err != nil {
		return err
	}
	return g.log(ctx, tx, status, note, now)
}

// markSame note, sur chaque signal à traiter, les autres machines où le même élément attend
// aussi : une décision peut alors valoir pour toutes (IntrusionTriage.Everywhere).
func (s *Store) markSame(ctx context.Context, sigs []IntrusionSignal) error {
	if !slices.ContainsFunc(sigs, func(g IntrusionSignal) bool { return g.fp != "" && !g.Closed }) {
		return nil
	}
	type element struct{ check, key, change, severity, fp string }
	nodes := map[element][]string{}
	if err := eachRow(ctx, s.db, func(rows *sql.Rows) error {
		var e element
		var node string
		if err := rows.Scan(&e.check, &e.key, &e.change, &e.severity, &e.fp, &node); err != nil {
			return err
		}
		nodes[e] = append(nodes[e], node)
		return nil
	}, `SELECT check_id, key, change, severity, fp, node FROM intrusion_signals WHERE closed_at='' AND fp!='' ORDER BY node`); err != nil {
		return err
	}
	for i := range sigs {
		g := &sigs[i]
		if g.Closed || g.fp == "" {
			continue
		}
		for _, n := range nodes[element{g.Check, g.Key, g.Change, g.Severity, g.fp}] {
			if n != g.Node {
				g.Same = append(g.Same, n)
			}
		}
	}
	return nil
}

// AcceptedIntrusions : les règles absolues écartées par l'utilisateur, encore en vigueur, les plus
// récentes d'abord. node vide : toutes les machines ; rien pour un accès limité à un dossier.
func (s *Store) AcceptedIntrusions(ctx context.Context, sc Scope, node string) ([]IntrusionSignal, error) {
	all, err := s.IntrusionSignals(ctx, sc, node, true)
	if err != nil {
		return nil, err
	}
	out := slices.DeleteFunc(all, func(g IntrusionSignal) bool { return g.AcceptedAt.IsZero() })
	slices.SortStableFunc(out, func(a, b IntrusionSignal) int { return b.AcceptedAt.Compare(a.AcceptedAt) })
	return out, nil
}
