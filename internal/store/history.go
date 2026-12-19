package store

import (
	"context"
	"database/sql"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/relevance"
)

// Historique des constats.
//
// Les constats sont recalculés à chaque lecture : une faille corrigée disparaît sans
// laisser de trace. Après chaque analyse, le collecteur compare donc les constats présents
// à ceux de l'analyse précédente (history_open) et inscrit dans history_events ce qui est
// apparu et ce qui a disparu, avec la raison. history_daily garde les compteurs du jour,
// pour suivre l'évolution sans recalculer le passé. Le web ne fait que lire ces tables.
const historySchema = `
CREATE TABLE IF NOT EXISTS history_open (
	target_id TEXT NOT NULL,
	vuln_id TEXT NOT NULL,
	ecosystem TEXT NOT NULL,
	package TEXT NOT NULL,
	version TEXT NOT NULL,
	target_name TEXT NOT NULL DEFAULT '',
	project TEXT NOT NULL DEFAULT '',
	severity TEXT NOT NULL DEFAULT '',
	priority INTEGER NOT NULL DEFAULT 0,
	relevance TEXT NOT NULL DEFAULT '',
	kev INTEGER NOT NULL DEFAULT 0,
	opened_at TEXT NOT NULL,
	PRIMARY KEY (target_id, vuln_id, ecosystem, package)
);
CREATE TABLE IF NOT EXISTS history_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	at TEXT NOT NULL,
	kind TEXT NOT NULL,
	target_id TEXT NOT NULL,
	target_name TEXT NOT NULL DEFAULT '',
	project TEXT NOT NULL DEFAULT '',
	vuln_id TEXT NOT NULL,
	ecosystem TEXT NOT NULL DEFAULT '',
	package TEXT NOT NULL DEFAULT '',
	version TEXT NOT NULL DEFAULT '',
	to_version TEXT NOT NULL DEFAULT '',
	severity TEXT NOT NULL DEFAULT '',
	priority INTEGER NOT NULL DEFAULT 0,
	relevance TEXT NOT NULL DEFAULT '',
	kev INTEGER NOT NULL DEFAULT 0,
	opened_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS history_events_at ON history_events(at);
CREATE TABLE IF NOT EXISTS history_daily (
	day TEXT PRIMARY KEY,
	open INTEGER NOT NULL,
	relevant INTEGER NOT NULL,
	urgent INTEGER NOT NULL,
	kev INTEGER NOT NULL,
	fixable INTEGER NOT NULL
);
`

// MetaHistorySince : date de la première analyse suivie (avant, rien n'est connu).
const MetaHistorySince = "history_since"

// Genres d'événements de l'historique.
const (
	EventNew       = "new"       // la faille apparaît sur la cible
	EventFixed     = "fixed"     // le paquet a été mis à jour : la version touchée n'est plus là
	EventRemoved   = "removed"   // le paquet n'est plus installé sur la cible
	EventGone      = "gone"      // la cible n'existe plus (conteneur supprimé, machine retirée)
	EventWithdrawn = "withdrawn" // même paquet, même version : l'avis ne la touche plus
	EventTriage    = "triage"    // décision humaine (lue dans triage_log)
)

// EventLabel donne le libellé d'un genre d'événement.
func EventLabel(kind string) string {
	switch kind {
	case EventNew:
		return "nouvelle"
	case EventFixed:
		return "corrigée"
	case EventRemoved:
		return "paquet retiré"
	case EventGone:
		return "cible retirée"
	case EventWithdrawn:
		return "avis révisé"
	case EventTriage:
		return "décision"
	}
	return kind
}

// Resolves dit si l'événement fait disparaître une faille.
func Resolves(kind string) bool {
	return kind == EventFixed || kind == EventRemoved || kind == EventGone || kind == EventWithdrawn
}

type historyKey struct{ target, vuln, eco, pkg string }

type historyRow struct {
	historyKey
	version, name, project, severity, relevance, opened string
	priority                                            int
	kev                                                 bool
}

// sameRow : les colonnes suivies de la ligne sont identiques (rien à réécrire).
func (r *historyRow) sameRow(o *historyRow) bool {
	return r.version == o.version && r.name == o.name && r.project == o.project && r.severity == o.severity &&
		r.priority == o.priority && r.relevance == o.relevance && r.kev == o.kev && r.opened == o.opened
}

var timestampSuffix = regexp.MustCompile(`-\d{6,}(T\d{4,6}Z?)?$`)

// StableName retire le suffixe horodaté que Coolify ajoute à chaque déploiement
// ("<uuid>-123456789" ou "<uuid>-20261215T090115"), pour qu'une application garde la même
// cible.
func StableName(name string) string { return timestampSuffix.ReplaceAllString(name, "") }

// stableTargetID : l'identifiant qu'aurait une cible nommée avant que StableName ne connaisse
// le suffixe de son déploiement. Sert à la reconnaître sous son nouveau nom.
func stableTargetID(id string) string { return StableName(id) }

// RecordHistory compare les constats présents à ceux de l'analyse précédente et inscrit ce
// qui a changé. À la toute première analyse, il ne fait que retenir l'état : les constats
// déjà là ne sont pas des « nouvelles » failles.
func (s *Store) RecordHistory(ctx context.Context) error {
	sn, err := s.snap(ctx)
	if err != nil {
		return err
	}
	cur := map[historyKey]*historyRow{}
	day := dailyCounts{}
	sn.each(FindingFilter{All: true}, func(f *Finding) {
		k := historyKey{f.TargetID, f.VulnID, f.Ecosystem, f.Package}
		if r, ok := cur[k]; ok {
			if !strings.Contains(", "+r.version+", ", ", "+f.Version+", ") {
				r.version += ", " + f.Version
			}
			r.priority = max(r.priority, f.Priority)
			return
		}
		cur[k] = &historyRow{
			historyKey: k, version: f.Version, name: cmpName(f), project: f.Project, severity: f.Severity,
			relevance: f.Relevance, priority: f.Priority, kev: f.KEV,
		}
		if f.Dismissed() {
			return
		}
		day.open++
		if f.Relevance == relevance.Relevant {
			day.relevant++
			if f.Priority >= 70 || f.KEV {
				day.urgent++
			}
			if f.KEV {
				day.kev++
			}
			if f.Fixed != "" {
				day.fixable++
			}
		}
	})
	// L'état précédent est lu avant la transaction (une seule connexion : on ne peut pas lire
	// à côté d'elle) ; seul le collecteur écrit cette table.
	old := map[historyKey]*historyRow{}
	if err := s.each(ctx, `SELECT target_id, vuln_id, ecosystem, package, version, target_name, project, severity, priority, relevance, kev, opened_at FROM history_open`, func(rows *sql.Rows) error {
		r := &historyRow{}
		if err := rows.Scan(&r.target, &r.vuln, &r.eco, &r.pkg, &r.version, &r.name, &r.project, &r.severity, &r.priority, &r.relevance, &r.kev, &r.opened); err != nil {
			return err
		}
		old[r.historyKey] = r
		return nil
	}); err != nil {
		return err
	}
	// Ce qui est installé maintenant ne sert qu'à dire pourquoi une faille a disparu : on ne
	// lit les paquets de toutes les cibles que s'il y en a une.
	present := map[string]bool{}
	installed := map[[3]string][]string{} // cible, écosystème, paquet → versions installées
	for k := range old {
		if _, still := cur[k]; still {
			continue
		}
		if err := s.loadInstalled(ctx, present, installed); err != nil {
			return err
		}
		break
	}

	return s.tx(ctx, func(tx *sql.Tx) error {
		ts := now()
		var since string
		_ = tx.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, MetaHistorySince).Scan(&since)
		first := since == ""
		event := func(kind string, r *historyRow, to string) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO history_events(at, kind, target_id, target_name, project, vuln_id, ecosystem, package, version, to_version, severity, priority, relevance, kev, opened_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				ts, kind, r.target, r.name, r.project, r.vuln, r.eco, r.pkg, r.version, to, r.severity, r.priority, r.relevance, r.kev, r.opened)
			return err
		}
		opened := map[historyKey]string{}
		for k, r := range old {
			if _, still := cur[k]; still {
				opened[k] = r.opened
				continue
			}
			// Même cible sous son nom stable : le constat continue, ce n'est ni une correction
			// ni une nouvelle faille.
			if moved := (historyKey{stableTargetID(k.target), k.vuln, k.eco, k.pkg}); moved != k {
				if _, ok := cur[moved]; ok {
					if _, seen := opened[moved]; !seen {
						opened[moved] = r.opened
					}
					continue
				}
			}
			if first {
				continue
			}
			kind, to := EventFixed, ""
			switch vs := installed[[3]string{k.target, k.eco, k.pkg}]; {
			case !present[k.target]:
				kind = EventGone
			case len(vs) == 0:
				kind = EventRemoved
			case slices.Contains(vs, r.version):
				kind = EventWithdrawn
			default:
				to = strings.Join(vs, ", ")
			}
			if err := event(kind, r, to); err != nil {
				return err
			}
		}
		// Seule la différence avec l'analyse précédente est écrite : d'une analyse à l'autre,
		// presque rien ne bouge, et réécrire toute la table coûtait plus que tout le reste.
		del, err := tx.PrepareContext(ctx, `DELETE FROM history_open WHERE target_id = ? AND vuln_id = ? AND ecosystem = ? AND package = ?`)
		if err != nil {
			return err
		}
		defer del.Close()
		for k := range old {
			if _, still := cur[k]; !still {
				if _, err := del.ExecContext(ctx, k.target, k.vuln, k.eco, k.pkg); err != nil {
					return err
				}
			}
		}
		up, err := tx.PrepareContext(ctx, `INSERT INTO history_open(target_id, vuln_id, ecosystem, package, version, target_name, project, severity, priority, relevance, kev, opened_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(target_id, vuln_id, ecosystem, package) DO UPDATE SET version=excluded.version, target_name=excluded.target_name,
				project=excluded.project, severity=excluded.severity, priority=excluded.priority, relevance=excluded.relevance, kev=excluded.kev, opened_at=excluded.opened_at`)
		if err != nil {
			return err
		}
		defer up.Close()
		for k, r := range cur {
			r.opened = opened[k]
			if r.opened == "" {
				r.opened = ts
				if !first {
					if err := event(EventNew, r, ""); err != nil {
						return err
					}
				}
			}
			if prev, had := old[k]; had && prev.sameRow(r) {
				continue
			}
			if _, err := up.ExecContext(ctx, k.target, k.vuln, k.eco, k.pkg, r.version, r.name, r.project, r.severity, r.priority, r.relevance, r.kev, r.opened); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO history_daily(day, open, relevant, urgent, kev, fixable) VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(day) DO UPDATE SET open=excluded.open, relevant=excluded.relevant, urgent=excluded.urgent, kev=excluded.kev, fixable=excluded.fixable`,
			ts[:10], day.open, day.relevant, day.urgent, day.kev, day.fixable); err != nil {
			return err
		}
		if first {
			_, err = tx.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, MetaHistorySince, ts)
		}
		return err
	})
}

func cmpName(f *Finding) string {
	if f.CoolifyName != "" {
		return f.CoolifyName
	}
	return f.TargetName
}

type dailyCounts struct{ open, relevant, urgent, kev, fixable int }

// HistoryEvent est une ligne du journal : une faille apparue ou disparue, ou une décision.
type HistoryEvent struct {
	At         time.Time
	Kind       string
	TargetID   string
	TargetName string
	Project    string
	VulnID     string
	Package    string
	Version    string
	ToVersion  string // corrigée : version installée maintenant
	Severity   string
	Priority   int
	Relevance  string
	KEV        bool
	OpenedAt   time.Time // apparition de la faille (disparition : depuis quand elle était là)
	Status     string    // décision : statut choisi
	Note       string    // décision : justification
}

// Label renvoie le libellé du genre d'événement.
func (e HistoryEvent) Label() string { return EventLabel(e.Kind) }

// Resolves dit si l'événement fait disparaître une faille.
func (e HistoryEvent) Resolves() bool { return Resolves(e.Kind) }

// Level renvoie le niveau de priorité au moment de l'événement.
func (e HistoryEvent) Level() string { return PriorityLevel(e.Priority) }

// Open renvoie depuis combien de temps la faille était là quand elle a disparu.
func (e HistoryEvent) Open() time.Duration {
	if e.OpenedAt.IsZero() || !e.Resolves() {
		return 0
	}
	return e.At.Sub(e.OpenedAt)
}

// HistoryFilter restreint le journal.
type HistoryFilter struct {
	Since    time.Time
	Until    time.Time // exclu (zéro : jusqu'à maintenant)
	Kind     string    // "", "resolved" (toutes les disparitions), "new", "triage" ou un genre précis
	Noise    bool      // bruit compris (par défaut : pertinentes seulement ; les décisions toujours)
	TargetID string
	Offset   int
	Limit    int
}

// History renvoie le journal, le plus récent d'abord : failles apparues et disparues,
// décisions de suivi.
func (s *Store) History(ctx context.Context, f HistoryFilter) ([]HistoryEvent, bool, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	since, until := "", "9999"
	if !f.Since.IsZero() {
		since = f.Since.UTC().Format(time.RFC3339)
	}
	if !f.Until.IsZero() {
		until = f.Until.UTC().Format(time.RFC3339)
	}
	var kinds []string
	switch f.Kind {
	case "":
		kinds = []string{EventNew, EventFixed, EventRemoved, EventGone, EventWithdrawn}
	case "resolved":
		kinds = []string{EventFixed, EventRemoved, EventGone, EventWithdrawn}
	case EventTriage:
	default:
		kinds = []string{f.Kind}
	}
	var q []string
	var args []any
	if len(kinds) > 0 {
		cond := `SELECT at, kind, target_id, target_name, project, vuln_id, package, version, to_version, severity, priority, relevance, kev, opened_at, '' AS status, '' AS note
			FROM history_events WHERE kind IN (` + strings.TrimSuffix(strings.Repeat("?,", len(kinds)), ",") + `) AND at >= ? AND at < ?`
		for _, k := range kinds {
			args = append(args, k)
		}
		args = append(args, since, until)
		if !f.Noise {
			cond += ` AND relevance = ?`
			args = append(args, relevance.Relevant)
		}
		if f.TargetID != "" {
			cond += ` AND target_id = ?`
			args = append(args, f.TargetID)
		}
		q = append(q, cond)
	}
	if f.Kind == "" || f.Kind == EventTriage {
		cond := `SELECT l.at, 'triage', l.target_id, COALESCE(NULLIF(t.coolify_name, ''), t.name, l.target_id), COALESCE(t.project, ''), l.vuln_id, '', '', '', '', 0, '', 0, '', l.status, l.note
			FROM triage_log l LEFT JOIN targets t ON t.id = l.target_id WHERE l.at >= ? AND l.at < ?`
		args = append(args, since, until)
		if f.TargetID != "" {
			cond += ` AND l.target_id = ?`
			args = append(args, f.TargetID)
		}
		q = append(q, cond)
	}
	args = append(args, limit+1, f.Offset)
	var out []HistoryEvent
	err := s.each(ctx, strings.Join(q, " UNION ALL ")+` ORDER BY 1 DESC LIMIT ? OFFSET ?`, func(r *sql.Rows) error {
		var e HistoryEvent
		var at, opened string
		if err := r.Scan(&at, &e.Kind, &e.TargetID, &e.TargetName, &e.Project, &e.VulnID, &e.Package, &e.Version, &e.ToVersion,
			&e.Severity, &e.Priority, &e.Relevance, &e.KEV, &opened, &e.Status, &e.Note); err != nil {
			return err
		}
		e.At, e.OpenedAt = ParseTime(at), ParseTime(opened)
		out = append(out, e)
		return nil
	}, args...)
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	return out, more, err
}

// HistoryDay résume une journée.
type HistoryDay struct {
	Day         time.Time
	New         int    // failles pertinentes apparues
	NewSeverity string // la gravité la plus haute parmi elles
	Resolved    int    // failles pertinentes disparues
	Triaged     int    // décisions de suivi
	Open        int    // failles pertinentes ouvertes en fin de journée (-1 : inconnu)
	Urgent      int
}

// HistoryTotals compte les événements d'une période.
type HistoryTotals struct {
	New, Resolved, Fixed, Gone, Triaged int
	Urgent                              int // failles urgentes ou exploitées disparues
}

// HistoryStats est le tableau de bord de l'historique.
type HistoryStats struct {
	Since           time.Time // début du suivi (zéro : pas encore d'analyse suivie)
	Today, Week     HistoryTotals
	Month           HistoryTotals
	Days            []HistoryDay // les derniers jours, du plus ancien au plus récent
	Open, Urgent    int          // pertinentes ouvertes, dont urgentes (dernier relevé)
	MedianFixAge    time.Duration
	OpenedThisWeek  int // apparues ces 7 jours et toujours ouvertes
	ResolvedAllTime int
}

// HistoryStats calcule les compteurs des derniers jours (pertinentes seulement).
func (s *Store) HistoryStats(ctx context.Context, days int, loc *time.Location) (HistoryStats, error) {
	var st HistoryStats
	if loc == nil {
		loc = time.Local
	}
	if v, _ := s.Meta(ctx, MetaHistorySince); v != "" {
		st.Since = ParseTime(v)
	}
	nowT := time.Now().In(loc)
	today := time.Date(nowT.Year(), nowT.Month(), nowT.Day(), 0, 0, 0, 0, loc)
	start := today.AddDate(0, 0, -(days - 1))
	st.Days = make([]HistoryDay, days)
	idx := map[string]int{}
	for i := range st.Days {
		d := start.AddDate(0, 0, i)
		st.Days[i] = HistoryDay{Day: d, Open: -1}
		idx[d.Format(time.DateOnly)] = i
	}
	week, month := today.AddDate(0, 0, -6), today.AddDate(0, 0, -29)
	add := func(t time.Time, apply func(*HistoryTotals)) {
		if !t.Before(today) {
			apply(&st.Today)
		}
		if !t.Before(week) {
			apply(&st.Week)
		}
		if !t.Before(month) {
			apply(&st.Month)
		}
	}
	from := start
	if month.Before(from) {
		from = month
	}
	fromS := from.UTC().Format(time.RFC3339)
	var ages []time.Duration
	if err := s.each(ctx, `SELECT at, kind, opened_at, priority, kev, severity FROM history_events WHERE relevance = ? AND at >= ?`, func(r *sql.Rows) error {
		var at, kind, opened, sev string
		var prio int
		var kev bool
		if err := r.Scan(&at, &kind, &opened, &prio, &kev, &sev); err != nil {
			return err
		}
		t := ParseTime(at).In(loc)
		i, inRange := idx[t.Format(time.DateOnly)]
		switch {
		case kind == EventNew:
			add(t, func(x *HistoryTotals) { x.New++ })
			if inRange {
				d := &st.Days[i]
				d.New++
				if d.NewSeverity == "" || osv.SeverityRank(sev) < osv.SeverityRank(d.NewSeverity) {
					d.NewSeverity = sev
				}
			}
		case Resolves(kind):
			add(t, func(x *HistoryTotals) {
				x.Resolved++
				if kind == EventGone {
					x.Gone++
				} else {
					x.Fixed++
				}
				if prio >= 70 || kev {
					x.Urgent++
				}
			})
			if inRange {
				st.Days[i].Resolved++
			}
			if o := ParseTime(opened); !o.IsZero() {
				ages = append(ages, ParseTime(at).Sub(o))
			}
		}
		return nil
	}, relevance.Relevant, fromS); err != nil {
		return st, err
	}
	if err := s.each(ctx, `SELECT at FROM triage_log WHERE at >= ?`, func(r *sql.Rows) error {
		var at string
		if err := r.Scan(&at); err != nil {
			return err
		}
		t := ParseTime(at).In(loc)
		add(t, func(x *HistoryTotals) { x.Triaged++ })
		if i, ok := idx[t.Format(time.DateOnly)]; ok {
			st.Days[i].Triaged++
		}
		return nil
	}, fromS); err != nil {
		return st, err
	}
	if err := s.each(ctx, `SELECT day, relevant, urgent FROM history_daily WHERE day >= ? ORDER BY day`, func(r *sql.Rows) error {
		var day string
		var open, urgent int
		if err := r.Scan(&day, &open, &urgent); err != nil {
			return err
		}
		if i, ok := idx[day]; ok {
			st.Days[i].Open, st.Days[i].Urgent = open, urgent
		}
		st.Open, st.Urgent = open, urgent
		return nil
	}, start.AddDate(0, 0, -1).Format(time.DateOnly)); err != nil {
		return st, err
	}
	if len(ages) > 0 {
		slices.Sort(ages)
		st.MedianFixAge = ages[len(ages)/2]
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM history_open WHERE relevance = ? AND opened_at >= ? AND opened_at > ?`,
		relevance.Relevant, week.UTC().Format(time.RFC3339), st.Since.UTC().Format(time.RFC3339)).Scan(&st.OpenedThisWeek); err != nil {
		return st, err
	}
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM history_events WHERE relevance = ? AND kind IN (?, ?, ?, ?)`,
		relevance.Relevant, EventFixed, EventRemoved, EventGone, EventWithdrawn).Scan(&st.ResolvedAllTime)
	return st, err
}

// loadInstalled remplit present (la cible est-elle encore là) et installed (versions installées
// de chaque paquet de chaque cible).
func (s *Store) loadInstalled(ctx context.Context, present map[string]bool, installed map[[3]string][]string) error {
	return s.each(ctx, `SELECT t.id, t.present, p.ecosystem, p.name, p.version FROM targets t LEFT JOIN packages p ON p.source = t.source`, func(r *sql.Rows) error {
		var id string
		var pres bool
		var eco, name, ver sql.NullString
		if err := r.Scan(&id, &pres, &eco, &name, &ver); err != nil {
			return err
		}
		present[id] = pres
		if pres && name.Valid {
			k := [3]string{id, eco.String, name.String}
			if !slices.Contains(installed[k], ver.String) {
				installed[k] = append(installed[k], ver.String)
			}
		}
		return nil
	})
}
