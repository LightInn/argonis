package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Ce que l'historique note en dehors des failles (issue 49) : gestes accomplis, PR ouvertes et
// fusionnées, décisions sur un signal d'intrusion, versions d'Argonis. Les signaux d'intrusion et
// les analyses en échec se lisent dans leurs propres tables.
const historyLogSchema = `
CREATE TABLE IF NOT EXISTS history_log (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	at TEXT NOT NULL,
	kind TEXT NOT NULL,
	ref TEXT NOT NULL,
	node TEXT NOT NULL DEFAULT '',
	project TEXT NOT NULL DEFAULT '',
	title TEXT NOT NULL DEFAULT '',
	note TEXT NOT NULL DEFAULT '',
	link TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT '',
	count INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS history_log_at ON history_log(at);
CREATE TABLE IF NOT EXISTS history_actions (
	action_id TEXT PRIMARY KEY,
	title TEXT NOT NULL DEFAULT '',
	project TEXT NOT NULL DEFAULT '',
	node TEXT NOT NULL DEFAULT '',
	fixes INTEGER NOT NULL DEFAULT 0,
	targets TEXT NOT NULL DEFAULT '[]',
	vulns TEXT NOT NULL DEFAULT '[]'
);
`

// Événements qui ne sont pas des failles.
const (
	EventActionDone        = "action_done"        // un geste de la liste À faire est accompli
	EventPROpened          = "pr_opened"          // une PR est ouverte sur un dépôt surveillé
	EventPRMerged          = "pr_merged"          // … ou fusionnée
	EventIntrusion         = "intrusion"          // un signal d'intrusion est apparu
	EventIntrusionDecision = "intrusion_decision" // une décision sur un signal
	EventArgonis           = "argonis"            // Argonis a changé de version
	EventScanFailed        = "scan_failed"        // une analyse a échoué
	// logPRSeen marque un dépôt déjà lu : ses PR d'avant ne sont pas des événements.
	logPRSeen = "pr_seen"
)

// KindOther : le filtre qui prend tout ce qui n'est pas une faille.
const KindOther = "other"

// logRow : une ligne à écrire dans history_log.
type logRow struct {
	at                                                  time.Time
	kind, ref, node, project, title, note, link, status string
	count                                               int
}

// logEvent écrit un événement ; ref le désigne parmi ceux de son genre.
func logEvent(ctx context.Context, tx *sql.Tx, e logRow) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO history_log(at, kind, ref, node, project, title, note, link, status, count) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ts(e.at), e.kind, e.ref, e.node, e.project, e.title, e.note, e.link, e.status, e.count)
	return err
}

// logPRs compare les PR lues à celles qu'on connaissait du dépôt et note les ouvertes et les
// fusionnées. À la première lecture, il ne fait que retenir.
func logPRs(ctx context.Context, tx *sql.Tx, scope string, prs []RepoPR) error {
	merged := map[int]bool{} // numéro → fusionnée
	if err := eachRow(ctx, tx, func(r *sql.Rows) error {
		var n int
		var m bool
		err := r.Scan(&n, &m)
		merged[n] = m
		return err
	}, `SELECT number, merged FROM repo_prs WHERE scope = ?`, scope); err != nil {
		return err
	}
	var seen int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM history_log WHERE kind = ? AND ref = ?`, logPRSeen, scope).Scan(&seen); err != nil {
		return err
	}
	now := time.Now()
	if seen == 0 {
		if err := logEvent(ctx, tx, logRow{at: now, kind: logPRSeen, ref: scope}); err != nil || len(merged) == 0 {
			return err
		}
	}
	for _, p := range prs {
		e := logRow{at: now, ref: scope + "#" + strconv.Itoa(p.Number), title: p.Title, note: scope, link: p.URL}
		if e.kind = prEvent(p, merged, now); e.kind == "" {
			continue
		}
		if e.kind == EventPRMerged && !p.MergedAt.IsZero() {
			e.at = p.MergedAt
		}
		if err := logEvent(ctx, tx, e); err != nil {
			return err
		}
	}
	return nil
}

// prEvent dit ce qui est arrivé à une PR depuis la dernière lecture ("" : rien) ; merged : les PR
// connues, fusionnées ou non. Une PR vue pour la première fois déjà fusionnée ne compte que si
// c'est récent : une plus vieille vient d'un changement de réglage.
func prEvent(p RepoPR, merged map[int]bool, now time.Time) string {
	was, known := merged[p.Number]
	switch {
	case p.Merged && !was && (known || now.Sub(p.MergedAt) < 48*time.Hour):
		return EventPRMerged
	case !p.Merged && !known:
		return EventPROpened
	}
	return ""
}

// log note une décision sur un signal.
func (g triagedSignal) log(ctx context.Context, tx *sql.Tx, status, note string, now time.Time) error {
	return logEvent(ctx, tx, logRow{at: now, kind: EventIntrusionDecision, ref: strconv.FormatInt(g.id, 10), node: g.node, title: g.title, note: note, status: status})
}

// knownAction : un geste qui était à faire au passage précédent.
type knownAction struct {
	title, project, node string
	fixes                int
	targets, vulns       []string
}

func (k knownAction) same(o knownAction) bool {
	return k.title == o.title && k.project == o.project && k.node == o.node && k.fixes == o.fixes && slices.Equal(k.targets, o.targets) && slices.Equal(k.vulns, o.vulns)
}

// recordActions note les gestes accomplis : partis de la liste alors que cette analyse a vu des
// failles corrigées sur leurs cibles (done ; un geste peut aussi partir regroupé autrement, ou parce
// qu'un avis est révisé).
func (s *Store) recordActions(ctx context.Context, h *historyRun, sn *snapshot) error {
	plan, err := s.planOf(ctx, sn)
	if err != nil {
		return err
	}
	cur := map[string]knownAction{}
	for i := range plan.Actions {
		if a := &plan.Actions[i]; a.Fixes > 0 {
			cur[a.ID] = knownOf(a)
		}
	}
	old, err := s.knownActions(ctx)
	if err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		for id, k := range old {
			if _, still := cur[id]; still {
				continue
			}
			if err := h.actionGone(ctx, tx, id, k); err != nil {
				return err
			}
		}
		return keepActions(ctx, tx, old, cur)
	})
}

func knownOf(a *Action) knownAction {
	k := knownAction{title: a.Title, project: a.Project, fixes: a.Fixes, vulns: a.Vulns}
	for _, t := range a.Targets {
		k.targets = append(k.targets, t.ID)
	}
	if len(a.Targets) == 1 {
		k.node = a.Targets[0].Node
	}
	return k
}

// keepActions retient les gestes nouveaux ou changés.
func keepActions(ctx context.Context, tx *sql.Tx, old, cur map[string]knownAction) error {
	for id, k := range cur {
		if o, had := old[id]; had && o.same(k) {
			continue
		}
		targets, _ := json.Marshal(k.targets) // des chaînes : jamais d'erreur
		vulns, _ := json.Marshal(k.vulns)
		if _, err := tx.ExecContext(ctx, `INSERT INTO history_actions(action_id, title, project, node, fixes, targets, vulns) VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(action_id) DO UPDATE SET title=excluded.title, project=excluded.project, node=excluded.node, fixes=excluded.fixes, targets=excluded.targets, vulns=excluded.vulns`,
			id, k.title, k.project, k.node, k.fixes, string(targets), string(vulns)); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) knownActions(ctx context.Context) (map[string]knownAction, error) {
	old := map[string]knownAction{}
	err := s.each(ctx, `SELECT action_id, title, project, node, fixes, targets, vulns FROM history_actions`, func(r *sql.Rows) error {
		var id, targets, vulns string
		var k knownAction
		if err := r.Scan(&id, &k.title, &k.project, &k.node, &k.fixes, &targets, &vulns); err != nil {
			return err
		}
		_ = json.Unmarshal([]byte(targets), &k.targets) // illisible : le geste se réécrit
		_ = json.Unmarshal([]byte(vulns), &k.vulns)
		old[id] = k
		return nil
	})
	return old, err
}

// actionGone retire un geste de la liste connue, et le note accompli s'il l'est.
func (h *historyRun) actionGone(ctx context.Context, tx *sql.Tx, id string, k knownAction) error {
	if slices.ContainsFunc(k.targets, func(t string) bool { return h.waiting[t] }) {
		return nil // une cible attend son rapprochement : on ne sait pas encore
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM history_actions WHERE action_id = ?`, id); err != nil {
		return err
	}
	if !h.done(k) {
		return nil
	}
	return logEvent(ctx, tx, logRow{at: ParseTime(h.ts), kind: EventActionDone, ref: id, node: k.node, project: k.project, title: k.title, count: k.fixes})
}

// done : des failles du geste viennent d'être corrigées sur ses cibles, et aucune n'y reste. Un geste
// parti pour une autre raison (regroupé autrement, avis révisé, cible retirée) n'est pas accompli.
func (h *historyRun) done(k knownAction) bool {
	on := map[[2]string]bool{}
	for _, t := range k.targets {
		for _, v := range k.vulns {
			on[[2]string{t, v}] = true
		}
	}
	for c := range h.cur {
		if on[[2]string{c.target, c.vuln}] {
			return false
		}
	}
	for f := range h.fixed {
		if on[f] {
			return true
		}
	}
	return false
}

// logEntries lit les événements qui ne sont pas des failles, sur la période de f. Ils
// appartiennent à la flotte : un dossier ou une étiquette n'en a aucun, ni un filtre qui ne
// concerne que des failles.
func (s *Store) logEntries(ctx context.Context, f HistoryFilter, limit int) ([]HistoryGroup, error) {
	kinds := logKinds(f.Kind)
	if len(kinds) == 0 || f.only != "" || f.ofVulns() {
		return nil, nil
	}
	since, until := f.span()
	q := `SELECT at, kind, ref, node, project, title, note, link, status, count FROM (
		SELECT at, kind, ref, node, project, title, note, link, status, count FROM history_log
		UNION ALL SELECT first_seen, 'intrusion', CAST(id AS TEXT), node, '', title, detail, '', severity, 0 FROM intrusion_signals
		UNION ALL SELECT finished_at, 'scan_failed', CAST(id AS TEXT), '', '', message, '', '', '', 0 FROM scans WHERE status = 'error' AND finished_at IS NOT NULL
	) WHERE at >= ? AND at < ? AND kind IN (?` + strings.Repeat(",?", len(kinds)-1) + `)`
	args := []any{since, until}
	for _, k := range kinds {
		args = append(args, k)
	}
	if f.Node != "" {
		q += ` AND node = ?`
		args = append(args, f.Node)
	}
	if f.Project != "" {
		q += ` AND project = ?`
		args = append(args, f.Project)
	}
	if f.Query != "" {
		p := likeAny(f.Query)
		q += ` AND (title LIKE ? ESCAPE '\' OR note LIKE ? ESCAPE '\' OR node LIKE ? ESCAPE '\' OR project LIKE ? ESCAPE '\')`
		args = append(args, p, p, p, p)
	}
	var out []HistoryGroup
	err := s.each(ctx, q+` ORDER BY at DESC, kind, title LIMIT ?`, func(r *sql.Rows) error {
		var g HistoryGroup
		var at string
		if err := r.Scan(&at, &g.Kind, &g.Ref, &g.Node, &g.Project, &g.Title, &g.Note, &g.Link, &g.Status, &g.Count); err != nil {
			return err
		}
		g.At = ParseTime(at)
		// Le même geste, fait dans plusieurs projets à la fois : une seule entrée.
		if n := len(out) - 1; n >= 0 && g.Kind == EventActionDone && out[n].Kind == g.Kind && out[n].At.Equal(g.At) && out[n].Title == g.Title {
			out[n].Targets++
			out[n].Count = max(out[n].Count, g.Count)
			if out[n].Project != g.Project {
				out[n].Project = ""
			}
			return nil
		}
		g.Targets = 1
		out = append(out, g)
		return nil
	}, append(args, limit)...)
	return out, err
}

// logKinds : les événements hors des failles qu'un filtre de genre demande.
func logKinds(kind string) []string {
	other := []string{EventActionDone, EventPROpened, EventPRMerged, EventIntrusion, EventArgonis, EventScanFailed}
	switch kind {
	case "":
		return append(other, EventIntrusionDecision)
	case KindOther:
		return other
	case EventTriage:
		return []string{EventIntrusionDecision}
	}
	return nil
}

// ofVulns : le filtre porte sur ce que seules des failles ont.
func (f *HistoryFilter) ofVulns() bool {
	return f.TargetID != "" || f.VulnID != "" || f.Package != "" || f.Severity != "" || f.KEV || f.Of != nil
}

// HistoryLog rend, un à un, les événements hors des failles du périmètre sc (export).
func (s *Store) HistoryLog(ctx context.Context, sc Scope, f HistoryFilter) ([]HistoryGroup, error) {
	in, err := s.targetsIn(ctx, sc)
	if err != nil || in != nil {
		return nil, err
	}
	return s.logEntries(ctx, f, f.Limit)
}

// likeAny : un motif LIKE qui contient text, ses jokers neutralisés.
func likeAny(text string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(text) + "%"
}

// HistoryKind dit si le journal connaît ce genre de filtre.
func HistoryKind(kind string) bool {
	return slices.Contains([]string{"", KindResolved, KindOther, EventNew, EventTriage}, kind)
}

// HistoryProjects : les projets que le journal connaît, pour son filtre.
func (s *Store) HistoryProjects(ctx context.Context, sc Scope) ([]string, error) {
	in, err := s.targetsIn(ctx, sc)
	if err != nil {
		return nil, err
	}
	q := statsScope{}
	if in != nil {
		q.only = idList(in)
	}
	var out []string
	err = s.each(ctx, `SELECT DISTINCT project FROM (SELECT target_id, project FROM history_open UNION SELECT target_id, project FROM history_events) WHERE project <> ''`+q.cond()+` ORDER BY project COLLATE NOCASE`, func(r *sql.Rows) error {
		var p string
		err := r.Scan(&p)
		out = append(out, p)
		return err
	}, q.args()...)
	return out, err
}
