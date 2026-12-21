package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Revérification d'un geste : « c'est fait, vérifie ». Le dashboard demande l'analyse des
// seules cibles du geste : une demande « target:<id> » par cible du principal (le collecteur
// relit ces cibles et rien d'autre), une tâche « scan » par secondaire concerné. Une fois
// tout relu puis rapproché, la revérification est close ; le dashboard compare alors les
// failles que le geste corrigeait à la demande avec celles qu'il corrige encore. Une cible
// qui n'a pas pu être relue (machine introuvable, secondaire muet, analyse en échec, image
// illisible) est notée avec sa raison : rien n'est conclu sur elle.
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
	message TEXT NOT NULL DEFAULT '',   -- avant v0.15 : ce qui n'a pas pu être relu (voir unread)
	targets TEXT NOT NULL DEFAULT '',   -- cibles du geste à la demande (JSON, []RecheckTarget)
	unread TEXT NOT NULL DEFAULT '',    -- cibles non relues et pourquoi (JSON, id → raison)
	kevs TEXT NOT NULL DEFAULT ''       -- parmi vulns, les exploitées en vrai à la demande, une par ligne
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
	KEVs        []string // parmi elles, les exploitées en vrai (vide avant v0.19)
	RequestedAt time.Time
	DoneAt      time.Time // zéro tant que l'analyse n'est pas finie
	Targets     []RecheckTarget
	// Unread : les cibles qui n'ont pas pu être relues, et pourquoi (« node2 n'a pas
	// répondu »). Une revérification d'avant leur suivi y met son message sous la clé "".
	Unread map[string]string

	local int    // recheckLocal*
	tasks string // tâches « scan » des secondaires
}

// RecheckTarget : une cible du geste à la demande de revérification.
type RecheckTarget struct {
	ID        string `json:"id"`
	Node      string `json:"node"`
	Name      string `json:"name"`
	Secondary bool   `json:"secondary,omitempty"` // relue par son secondaire (tâche « scan »)
}

// Done dit si la revérification est close.
func (r Recheck) Done() bool { return !r.DoneAt.IsZero() }

// Read : les cibles effectivement relues, seules à permettre une conclusion.
func (r Recheck) Read() []RecheckTarget {
	if _, legacy := r.Unread[""]; legacy {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(r.Targets), func(t RecheckTarget) bool { _, ok := r.Unread[t.ID]; return ok })
}

// UnreadReasons : pourquoi des cibles n'ont pas été relues, sans doublon (plusieurs cibles
// d'une machine muette n'en font qu'une), dans l'ordre des cibles.
func (r Recheck) UnreadReasons() []string {
	var out []string
	add := func(m string) {
		if m != "" && !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	add(r.Unread[""])
	for _, t := range r.Targets {
		add(r.Unread[t.ID])
	}
	return out
}

// markUnread note la raison des cibles de r que keep retient, sauf celles déjà notées. Une
// revérification demandée avant le suivi par cible (Targets vide) la garde sous la clé "" :
// sans savoir quelles cibles elle concerne, rien n'y est conclu.
func markUnread(r *Recheck, reason string, keep func(RecheckTarget) bool) {
	if len(r.Targets) == 0 {
		if _, done := r.Unread[""]; !done {
			r.Unread = map[string]string{"": reason}
		}
		return
	}
	for _, t := range r.Targets {
		if _, done := r.Unread[t.ID]; done || !keep(t) {
			continue
		}
		if r.Unread == nil {
			r.Unread = map[string]string{}
		}
		r.Unread[t.ID] = reason
	}
}

// fixedMap : les failles que le geste corrige (aucune s'il a disparu du plan).
func (a *Action) fixedMap() map[string]bool {
	if a == nil {
		return nil
	}
	return a.fixed
}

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

// RecheckOutcome : ce qu'une revérification close a trouvé, toutes les cibles relues.
type RecheckOutcome struct {
	Total, Remaining int // failles revérifiées, et celles que le geste corrige encore
	// KEVGone, KEVLeft : parmi les exploitées à la demande, celles parties et celles encore là.
	KEVGone, KEVLeft int
	// Left : geste d'une dépendance, les paquets qui restent à monter et leurs failles
	// revérifiées encore là, les plus pressants d'abord ; vide pour les autres gestes.
	Left []RecheckLeft
	// Urgent : le geste est encore urgent (sinon, ce qui reste peut attendre son tour).
	Urgent bool
}

// RecheckLeft : un paquet qui reste à monter après une revérification.
type RecheckLeft struct {
	Name, To string
	Vulns    int
}

// Outcome dit ce qui est parti et ce qui reste, tel que le plan actuel décrit le geste (a nil :
// il a disparu du plan, tout est parti).
func (r Recheck) Outcome(a *Action) RecheckOutcome {
	o := RecheckOutcome{Total: len(r.Vulns), Remaining: r.Remaining(a)}
	for _, v := range r.KEVs {
		if _, ok := a.fixedMap()[v]; ok {
			o.KEVLeft++
		} else {
			o.KEVGone++
		}
	}
	if a == nil {
		return o
	}
	o.Urgent = a.Urgent
	switch {
	case a.Kind == ActDep && o.Remaining > 0:
		o.Left = []RecheckLeft{{Name: a.Package, To: a.To, Vulns: o.Remaining}}
	case a.Kind == ActDeps:
		o.Left = r.packagesLeft(a)
	}
	return o
}

// packagesLeft : les paquets du geste de dépendances a qui portent encore une faille revérifiée.
func (r Recheck) packagesLeft(a *Action) []RecheckLeft {
	asked := make(map[string]bool, len(r.Vulns))
	for _, v := range r.Vulns {
		asked[v] = true
	}
	var out []RecheckLeft
	for _, p := range a.Packages {
		n := 0
		for _, v := range p.Vulns {
			if asked[v] {
				n++
			}
		}
		if n > 0 {
			out = append(out, RecheckLeft{Name: p.Short(), To: p.To, Vulns: n})
		}
	}
	return out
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
	r := Recheck{ActionID: a.ID, Title: a.Title, Vulns: a.Fixed(), KEVs: slices.Sorted(maps.Keys(a.kevs)), RequestedAt: time.Now().UTC().Truncate(time.Second)}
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
	if err := recheckTargets(ctx, tx, r, ids); err != nil {
		return err
	}
	ts := r.RequestedAt.Format(time.RFC3339)
	local, secondaries, err := requestLocalReads(ctx, tx, r, ts)
	if err != nil {
		return err
	}
	tasks, err := requestNodeReads(ctx, tx, r, secondaries)
	if err != nil {
		return err
	}
	r.local, r.tasks = recheckLocalNone, strings.Join(tasks, ",")
	if local > 0 {
		r.local = recheckLocalAsked
	}
	done := ""
	if local == 0 && len(tasks) == 0 {
		done = ts // rien à relire : close d'entrée, ses cibles non relues disent pourquoi
		r.DoneAt = r.RequestedAt
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO rechecks(action_id, title, vulns, requested_at, local, tasks, done_at, targets, unread, kevs) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ActionID, r.Title, strings.Join(r.Vulns, "\n"), ts, r.local, r.tasks, done, jsonText(r.Targets), jsonText(r.Unread), strings.Join(r.KEVs, "\n"))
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

// requestLocalReads dépose une demande d'analyse par cible de r relue par le collecteur, et
// rend leur nombre et les secondaires qui portent les autres.
func requestLocalReads(ctx context.Context, tx *sql.Tx, r *Recheck, ts string) (int, []string, error) {
	local := 0
	var secondaries []string
	for _, t := range r.Targets {
		if _, gone := r.Unread[t.ID]; gone {
			continue
		}
		if t.Secondary {
			if !slices.Contains(secondaries, t.Node) {
				secondaries = append(secondaries, t.Node)
			}
			continue
		}
		local++
		if _, err := tx.ExecContext(ctx, `INSERT INTO scan_requests(requested_at, kind) VALUES (?, ?)`, ts, scanTargetPrefix+t.ID); err != nil {
			return 0, nil, err
		}
	}
	return local, secondaries, nil
}

// requestNodeReads demande une tâche « scan » à chaque secondaire ; celles d'un secondaire
// retiré ou révoqué sont notées non relues.
func requestNodeReads(ctx context.Context, tx *sql.Tx, r *Recheck, secondaries []string) ([]string, error) {
	var tasks []string
	for _, node := range secondaries {
		id, err := requestNodeTask(ctx, tx, node, TaskScan)
		if errors.Is(err, ErrUnknownTask) {
			markUnread(r, node+" ne peut pas être relu (secondaire retiré ou révoqué)", onNode(node))
			continue
		}
		if err != nil {
			return nil, err
		}
		tasks = append(tasks, strconv.FormatInt(id, 10))
	}
	return tasks, nil
}

// recheckTargets décrit les cibles ids de r : machine, nom, et si leur secondaire les relit
// (les autres, celles du principal et de ses machines, sont relues par le collecteur). Une
// cible oubliée depuis le calcul du plan est notée non relue.
func recheckTargets(ctx context.Context, tx *sql.Tx, r *Recheck, ids []string) error {
	for _, id := range ids {
		t := RecheckTarget{ID: id, Name: id}
		var role string
		err := tx.QueryRowContext(ctx, `SELECT t.node, t.name, COALESCE(n.role, '') FROM targets t LEFT JOIN nodes n ON n.name = t.node WHERE t.id=?`, id).Scan(&t.Node, &t.Name, &role)
		if errors.Is(err, sql.ErrNoRows) {
			r.Targets = append(r.Targets, t)
			markUnread(r, id+" n'est plus connue d'Argonis", func(x RecheckTarget) bool { return x.ID == id })
			continue
		}
		if err != nil {
			return err
		}
		t.Secondary = role == RoleSecondary
		r.Targets = append(r.Targets, t)
	}
	return nil
}

// onNode retient les cibles de la machine node.
func onNode(node string) func(RecheckTarget) bool {
	return func(t RecheckTarget) bool { return t.Node == node }
}

// jsonText : v en JSON, "" s'il est vide.
func jsonText[T any](v T) string {
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" || string(b) == "{}" || string(b) == "[]" {
		return ""
	}
	return string(b)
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

// RecheckEnd : comment s'est finie l'analyse qui clôt des revérifications.
type RecheckEnd struct {
	Err error // l'analyse a échoué : rien n'est conclu sur les cibles qu'elle devait relire
	// Incomplete : le rapprochement est partiel (fiches non récupérées), ce qu'il dit des
	// failles absentes ne vaut rien ; rien n'est conclu sur ce qu'il a relu.
	Incomplete string
}

// RecheckUnread note les cibles que l'analyse en cours n'a pas pu relire (collecteur), dans
// les revérifications qu'elle a prises.
func (s *Store) RecheckUnread(ctx context.Context, unread map[string]string) error {
	if len(unread) == 0 {
		return nil
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		rs, err := scanRechecks(ctx, tx, `WHERE done_at='' AND local=?`, recheckLocalTaken)
		if err != nil {
			return err
		}
		for i := range rs {
			noteUnread(&rs[i], unread)
			if _, err := tx.ExecContext(ctx, `UPDATE rechecks SET unread=? WHERE id=?`, jsonText(rs[i].Unread), rs[i].ID); err != nil {
				return err
			}
		}
		return nil
	})
}

// noteUnread note dans r les cibles du collecteur que unread dit non relues. Une
// revérification d'avant le suivi par cible ne dit pas les siennes : toute cible non relue
// de l'analyse peut en être, elle n'est pas conclue.
func noteUnread(r *Recheck, unread map[string]string) {
	if len(r.Targets) == 0 {
		for _, id := range slices.Sorted(maps.Keys(unread)) {
			markUnread(r, unread[id], nil)
			break
		}
		return
	}
	for _, t := range r.Targets {
		if reason, ok := unread[t.ID]; ok && !t.Secondary {
			markUnread(r, reason, func(x RecheckTarget) bool { return x.ID == t.ID })
		}
	}
}

// FinishRechecks close ce que l'analyse partie à started a relu (collecteur, après chaque
// analyse) : la partie locale des revérifications prises avant elle, et les tâches des
// secondaires finies avant son départ (leur inventaire, reçu avant la fin de la tâche, est
// donc dans ce rapprochement). Une analyse en échec close les revérifications prises, leurs
// cibles notées non relues, plutôt que de les laisser attendre sans fin.
func (s *Store) FinishRechecks(ctx context.Context, started time.Time, end RecheckEnd) error {
	start := started.UTC().Format(time.RFC3339)
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := expireTasks(ctx, tx); err != nil {
			return err
		}
		taken, err := scanRechecks(ctx, tx, `WHERE done_at='' AND local=?`, recheckLocalTaken)
		if err != nil {
			return err
		}
		for i := range taken {
			r := &taken[i]
			done := ""
			switch {
			case end.Err != nil:
				markUnread(r, "analyse en échec : "+clipMessage(end.Err.Error()), func(RecheckTarget) bool { return true })
				done = now()
			case end.Incomplete != "":
				markUnread(r, "rapprochement incomplet : "+clipMessage(end.Incomplete), func(t RecheckTarget) bool { return !t.Secondary })
			}
			if _, err := tx.ExecContext(ctx, `UPDATE rechecks SET local=?, done_at=?, unread=? WHERE id=?`,
				recheckLocalNone, done, jsonText(r.Unread), r.ID); err != nil {
				return err
			}
		}
		if end.Err == nil {
			return closeRelaid(ctx, tx, start, end.Incomplete)
		}
		return nil
	})
}

// closeRelaid close les revérifications dont il ne restait que les secondaires à attendre,
// quand toutes leurs tâches ont fini avant start. Les cibles d'un secondaire dont la tâche a
// échoué ou expiré sont notées non relues, comme toutes celles des secondaires quand le
// rapprochement est incomplet.
func closeRelaid(ctx context.Context, tx *sql.Tx, start, incomplete string) error {
	rs, err := scanRechecks(ctx, tx, `WHERE done_at='' AND local=?`, recheckLocalNone)
	if err != nil {
		return err
	}
	for i := range rs {
		r := &rs[i]
		done, problems, err := tasksDone(ctx, tx, r.tasks, start)
		if err != nil {
			return err
		}
		if !done {
			continue
		}
		for _, node := range slices.Sorted(maps.Keys(problems)) {
			markUnread(r, problems[node], onNode(node))
		}
		if incomplete != "" {
			markUnread(r, "rapprochement incomplet : "+clipMessage(incomplete), func(t RecheckTarget) bool { return t.Secondary })
		}
		if _, err := tx.ExecContext(ctx, `UPDATE rechecks SET done_at=?, unread=? WHERE id=?`, now(), jsonText(r.Unread), r.ID); err != nil {
			return err
		}
	}
	return nil
}

// tasksDone dit si toutes les tâches de la liste sont finies avant start, et rend, par
// secondaire, pourquoi la sienne n'a rien relu (échec, ou secondaire muet).
func tasksDone(ctx context.Context, tx *sql.Tx, list, start string) (bool, map[string]string, error) {
	problems := map[string]string{}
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
			return false, nil, err
		}
		switch {
		case status == TaskPending || status == TaskRunning || doneAt >= start:
			return false, nil, nil
		case status == TaskExpired:
			problems[node] = node + " n'a pas répondu"
		case status != TaskOK:
			problems[node] = node + " : " + cmp.Or(msg, "échec de l'analyse")
		}
	}
	return true, problems, nil
}

func clipMessage(m string) string {
	if len(m) > 500 {
		return m[:500] + "…"
	}
	return m
}

// Rechecks rend la dernière revérification de chaque geste, en cours ou close depuis moins de
// RecheckKeep, vue du périmètre sc : restreinte à un dossier ou une étiquette, une
// revérification ne garde que leurs cibles (et ce qui n'a pas pu en être relu) et les
// failles qu'elles ont ou ont eues ; sans aucune de leurs cibles, elle n'y est pas.
func (s *Store) Rechecks(ctx context.Context, sc Scope) (map[string]Recheck, error) {
	since := time.Now().UTC().Add(-RecheckKeep).Format(time.RFC3339)
	rs, err := scanRechecks(ctx, s.db, `WHERE id IN (SELECT MAX(id) FROM rechecks GROUP BY action_id) AND (done_at='' OR done_at >= ?)`, since)
	if err != nil {
		return nil, err
	}
	in, err := s.targetsIn(ctx, sc)
	if err != nil {
		return nil, err
	}
	var had map[string]bool
	if in != nil && len(rs) > 0 {
		if had, err = s.vulnsHad(ctx, in); err != nil {
			return nil, err
		}
	}
	out := make(map[string]Recheck, len(rs))
	for _, r := range rs {
		if in != nil {
			var ok bool
			if r, ok = recheckIn(r, in, had); !ok {
				continue
			}
		}
		out[r.ActionID] = r
	}
	return out, nil
}

// vulnsHad : les failles que les cibles in ont ou ont eues, d'après l'historique.
func (s *Store) vulnsHad(ctx context.Context, in map[string]bool) (map[string]bool, error) {
	had := map[string]bool{}
	ids := idList(in)
	err := s.each(ctx, `SELECT vuln_id FROM history_events WHERE target_id IN (SELECT value FROM json_each(?))
		UNION SELECT vuln_id FROM history_open WHERE target_id IN (SELECT value FROM json_each(?))`, func(rows *sql.Rows) error {
		var v string
		err := rows.Scan(&v)
		had[v] = true
		return err
	}, ids, ids)
	return had, err
}

// recheckIn : la revérification r restreinte aux cibles in et aux failles had qu'elles ont ou
// ont eues (voir Rechecks) ; faux quand elle n'a aucune de ces cibles. La raison d'une cible
// non relue est tue : son message (une analyse en échec, un secondaire muet) peut nommer les
// machines des autres dossiers, et la vue d'un dossier est aussi celle d'un accès limité.
func recheckIn(r Recheck, in, had map[string]bool) (Recheck, bool) {
	targets := slices.DeleteFunc(slices.Clone(r.Targets), func(t RecheckTarget) bool { return !in[t.ID] })
	if len(targets) == 0 {
		return r, false
	}
	unread := map[string]string{}
	for _, t := range targets {
		if _, ok := r.Unread[t.ID]; ok {
			unread[t.ID] = t.Name + " n'a pas pu être relue"
		}
	}
	gone := func(v string) bool { return !had[v] }
	r.Targets, r.Unread = targets, unread
	r.Vulns, r.KEVs = slices.DeleteFunc(slices.Clone(r.Vulns), gone), slices.DeleteFunc(slices.Clone(r.KEVs), gone)
	return r, true
}

func scanRechecks(ctx context.Context, q querier, where string, args ...any) ([]Recheck, error) {
	var out []Recheck
	err := eachRow(ctx, q, func(rows *sql.Rows) error {
		var r Recheck
		var vulns, req, done, message, targets, unread, kevs string
		if err := rows.Scan(&r.ID, &r.ActionID, &r.Title, &vulns, &req, &done, &message, &r.local, &r.tasks, &targets, &unread, &kevs); err != nil {
			return err
		}
		if vulns != "" {
			r.Vulns = strings.Split(vulns, "\n")
		}
		if kevs != "" {
			r.KEVs = strings.Split(kevs, "\n")
		}
		r.RequestedAt, r.DoneAt = ParseTime(req), ParseTime(done)
		if targets != "" {
			_ = json.Unmarshal([]byte(targets), &r.Targets) // écrit par ce paquet ; illisible : aucune cible connue
		}
		if unread != "" {
			_ = json.Unmarshal([]byte(unread), &r.Unread)
		}
		if message != "" && len(r.Targets) == 0 {
			// Revérification d'avant le suivi par cible : son message disait ce qui manquait,
			// sans dire quelles cibles ; rien n'est conclu.
			r.Unread = map[string]string{"": message}
		}
		out = append(out, r)
		return nil
	}, `SELECT id, action_id, title, vulns, requested_at, done_at, message, local, tasks, targets, unread, kevs FROM rechecks `+where, args...)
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
