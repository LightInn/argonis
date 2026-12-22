package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/LightInn/argonis/internal/relevance"
)

// Cibles suivies par l'historique (issue 51).
//
// Une faille n'est « nouvelle » que sur une cible déjà connue. Trois cas la faisaient passer pour
// telle, par dizaines de milliers à la fois :
//
//   - la première analyse d'une cible : un seul événement « cible ajoutée », qui compte ses failles ;
//     une cible partie puis revenue de même, et ses failles gardent leur date d'apparition ;
//   - un inventaire reçu pendant le rapprochement avec OSV : ses paquets ne sont pas encore
//     rapprochés. La cible attend l'analyse suivante, au lieu d'être retenue presque sans failles
//     puis d'en gagner des milliers ;
//   - une nouvelle version d'Argonis qui reconnaît plus de paquets : les avis publiés avant l'analyse
//     précédente n'arrivent pas, Argonis les voit enfin. Un seul événement par cible, « détection
//     élargie ».

const historyTargetsSchema = `
CREATE TABLE IF NOT EXISTS history_targets (
	target_id TEXT PRIMARY KEY,
	since TEXT NOT NULL DEFAULT '',
	gone_at TEXT NOT NULL DEFAULT ''
);
`

const (
	// MetaMatchedAt : début du dernier rapprochement complet avec OSV.
	MetaMatchedAt = "osv_matched_at"
	// metaHistoryVersion, metaHistoryLast : la version d'Argonis et la date du dernier passage.
	metaHistoryVersion = "history_version"
	metaHistoryLast    = "history_last"
)

// Événements qui comptent des failles au lieu d'en nommer une.
const (
	EventAdded   = "added"   // première analyse de la cible, ou son retour
	EventWidened = "widened" // une nouvelle version d'Argonis reconnaît plus de failles
	// eventListed : une « nouvelle » d'avant ces événements, comptée depuis dans un « added ». Gardée
	// en base, montrée nulle part.
	eventListed = "listed"
)

// Causes d'une faille nouvelle (HistoryEvent.Cause).
const (
	CauseAdvisory = "advisory" // l'avis vient de paraître, le paquet n'a pas bougé
	CausePackage  = "package"  // le paquet vient d'être installé ou changé de version
	CauseBack     = "back"     // « added » : une cible connue, de retour
)

// CauseLabel dit une cause en clair.
func CauseLabel(cause string) string {
	switch cause {
	case CauseAdvisory:
		return "nouvel avis"
	case CausePackage:
		return "paquet installé ou changé"
	case CauseBack:
		return "de retour"
	}
	return cause
}

// tally compte les failles d'un événement qui en regroupe.
type tally struct {
	target, name, project, cause string
	total, relevant, prio        int
	kev                          bool
}

func (y *tally) add(r *historyRow) {
	y.name, y.project = r.name, r.project
	y.total++
	if r.relevance == relevance.Relevant {
		y.relevant++
		y.prio = max(y.prio, r.priority)
		y.kev = y.kev || r.kev
	}
}

// loadTargets lit les cibles suivies, celles qui attendent leur rapprochement et ce qui a changé
// d'Argonis depuis le dernier passage.
func (h *historyRun) loadTargets(ctx context.Context, s *Store) error {
	if !h.first {
		if err := s.seedHistoryTargets(ctx); err != nil {
			return err
		}
	}
	h.known, h.stable = map[string]string{}, map[string]bool{}
	if err := s.each(ctx, `SELECT target_id, gone_at FROM history_targets`, func(r *sql.Rows) error {
		var id, gone string
		if err := r.Scan(&id, &gone); err != nil {
			return err
		}
		h.known[id] = gone
		h.stable[stableTargetID(id)] = true
		return nil
	}); err != nil {
		return err
	}
	matched, err := s.Meta(ctx, MetaMatchedAt)
	if err != nil {
		return err
	}
	h.analysed, h.waiting = map[string]bool{}, map[string]bool{}
	if err := s.each(ctx, `SELECT t.id, src.changed_at FROM targets t JOIN sources src ON src.id = t.source WHERE t.present = 1 AND src.pkg_count > 0`, func(r *sql.Rows) error {
		var id, changed string
		if err := r.Scan(&id, &changed); err != nil {
			return err
		}
		if matched != "" && changed > matched {
			h.waiting[id] = true
		} else {
			h.analysed[id] = true
		}
		return nil
	}); err != nil {
		return err
	}
	return h.loadRun(ctx, s)
}

// loadRun : la version d'Argonis a-t-elle changé depuis le dernier passage, et quand était-ce.
func (h *historyRun) loadRun(ctx context.Context, s *Store) error {
	var err error
	if h.version, err = s.Meta(ctx, MetaMatchVersion); err != nil {
		return err
	}
	if h.before, err = s.Meta(ctx, metaHistoryVersion); err != nil {
		return err
	}
	last, err := s.Meta(ctx, metaHistoryLast)
	if err != nil {
		return err
	}
	h.last = ParseTime(last)
	if h.last.IsZero() { // base d'avant ce suivi : le dernier relevé quotidien
		var day sql.NullString
		if err := s.db.QueryRowContext(ctx, `SELECT MAX(day) FROM history_daily`).Scan(&day); err != nil {
			return err
		}
		if t, err := time.Parse(time.DateOnly, day.String); err == nil {
			h.last = t
		}
	}
	h.upgraded = !h.first && h.version != "" && h.version != h.before
	return nil
}

// skipWaiting laisse telles quelles les lignes des cibles qui attendent leur rapprochement.
func (h *historyRun) skipWaiting() {
	if len(h.waiting) == 0 {
		return
	}
	for _, m := range []map[historyKey]*historyRow{h.cur, h.old} {
		for k := range m {
			if h.waiting[k.target] {
				delete(m, k)
			}
		}
	}
}

// appeared classe une faille absente du passage précédent : comptée avec sa cible, comptée parmi
// ce qu'Argonis reconnaît enfin, ou nouvelle, avec sa cause.
func (h *historyRun) appeared(r *historyRow) (kind, cause string) {
	gone, known := h.known[r.target]
	switch {
	case h.first:
		return "", ""
	case !known && !h.stable[r.target], gone != "":
		return "", "" // compté par addedTargets
	case h.upgraded && r.published.Before(h.last):
		h.tallyOf(EventWidened, r.target).add(r)
		return "", ""
	case h.sameVersion(r) || h.ts != "" && ParseTime(h.ts).Sub(r.published) < 30*24*time.Hour:
		return EventNew, CauseAdvisory
	}
	return EventNew, CausePackage
}

// sameVersion : une autre faille du même paquet, à la même version, était déjà là.
func (h *historyRun) sameVersion(r *historyRow) bool {
	if h.versions == nil {
		h.versions = map[[4]string]bool{}
		for k, o := range h.old {
			h.versions[[4]string{k.target, k.eco, k.pkg, o.version}] = true
		}
	}
	return h.versions[[4]string{r.target, r.eco, r.pkg, r.version}]
}

func (h *historyRun) tallyOf(kind, target string) *tally {
	k := [2]string{kind, target}
	if h.tallies == nil {
		h.tallies = map[[2]string]*tally{}
	}
	if h.tallies[k] == nil {
		h.tallies[k] = &tally{target: target}
	}
	return h.tallies[k]
}

// addedTargets compte les failles des cibles analysées pour la première fois, ou de retour.
func (h *historyRun) addedTargets() {
	if h.first {
		return
	}
	for _, r := range h.cur {
		gone, known := h.known[r.target]
		if !h.analysed[r.target] || known && gone == "" || !known && h.stable[r.target] {
			continue
		}
		y := h.tallyOf(EventAdded, r.target)
		y.add(r)
		if known {
			y.cause = CauseBack
		}
	}
}

// restoreOpened : les failles d'une cible de retour gardent la date où elles sont apparues.
func (h *historyRun) restoreOpened(ctx context.Context, s *Store, opened map[historyKey]string) error {
	back := map[string]bool{}
	for id := range h.analysed {
		if h.known[id] != "" {
			back[id] = true
		}
	}
	if len(back) == 0 {
		return nil
	}
	return s.each(ctx, `SELECT target_id, vuln_id, ecosystem, package, opened_at FROM history_events
		WHERE kind = ? AND opened_at <> '' AND target_id IN (SELECT value FROM json_each(?)) ORDER BY id`, func(r *sql.Rows) error {
		var k historyKey
		var at string
		if err := r.Scan(&k.target, &k.vuln, &k.eco, &k.pkg, &at); err != nil {
			return err
		}
		if h.cur[k] != nil {
			opened[k] = at
		}
		return nil
	}, EventGone, idList(back))
}

// closeTargets écrit, d'un bloc, les événements comptés et l'état des cibles : interrompu avant, le
// passage suivant recompte la cible entière.
func (h *historyRun) closeTargets(ctx context.Context, tx *sql.Tx) error {
	for k, y := range h.tallies {
		if _, err := tx.ExecContext(ctx, `INSERT INTO history_events(at, kind, target_id, target_name, project, vuln_id, priority, relevance, kev, cause, count, count_relevant, to_version)
			VALUES (?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?)`,
			h.ts, k[0], y.target, y.name, y.project, y.prio, relevance.Relevant, y.kev, y.cause, y.total, y.relevant, h.widenedBy(k[0])); err != nil {
			return err
		}
	}
	for id := range h.analysed {
		if gone, known := h.known[id]; known && gone == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO history_targets(target_id, since) VALUES (?, ?) ON CONFLICT(target_id) DO UPDATE SET gone_at = ''`, id, h.ts); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE history_targets SET gone_at = ? WHERE gone_at = '' AND target_id NOT IN (SELECT id FROM targets WHERE present = 1)`, h.ts); err != nil {
		return err
	}
	return h.closeVersion(ctx, tx)
}

// closeVersion note la version d'Argonis qui a fait ce passage, et son changement.
func (h *historyRun) closeVersion(ctx context.Context, tx *sql.Tx) error {
	if h.upgraded && h.before != "" {
		if err := logEvent(ctx, tx, logRow{at: ParseTime(h.ts), kind: EventArgonis, ref: h.version, title: h.version, note: h.before}); err != nil {
			return err
		}
	}
	for k, v := range map[string]string{metaHistoryVersion: h.version, metaHistoryLast: h.ts} {
		if _, err := tx.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, k, v); err != nil {
			return err
		}
	}
	return nil
}

// widenedBy : la version d'Argonis qui élargit la détection.
func (h *historyRun) widenedBy(kind string) string {
	if kind == EventWidened {
		return h.version
	}
	return ""
}

// seedHistoryTargets reprend, une fois, une base d'avant ce suivi : les cibles déjà vues sont
// connues, et les « nouvelles » de leur première analyse deviennent un seul événement. Les lignes
// d'origine restent en base, sous un genre que rien n'affiche.
func (s *Store) seedHistoryTargets(ctx context.Context) error {
	if done, err := exists(ctx, s.db, `SELECT 1 FROM history_targets LIMIT 1`); err != nil || done {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{
			`INSERT INTO history_targets(target_id, since, gone_at)
				SELECT target_id, MIN(at), '' FROM (SELECT target_id, opened_at AS at FROM history_open UNION ALL SELECT target_id, at FROM history_events) WHERE target_id <> '' GROUP BY target_id`,
			`UPDATE history_targets SET gone_at = COALESCE((SELECT last_seen FROM targets WHERE id = target_id), since) WHERE target_id NOT IN (SELECT id FROM targets WHERE present = 1)`,
			// Première analyse : les « nouvelles » du premier instant connu de la cible.
			`CREATE TEMP TABLE first_scans AS
				SELECT e.target_id, e.at, MAX(e.target_name) AS name, MAX(e.project) AS project, COUNT(*) AS n, SUM(e.relevance = 'relevant') AS rel,
					MAX(CASE WHEN e.relevance = 'relevant' THEN e.priority ELSE 0 END) AS prio, MAX(e.relevance = 'relevant' AND e.kev) AS kev
				FROM history_events e JOIN (
					SELECT target_id, MIN(at) AS at FROM (
						SELECT target_id, opened_at AS at FROM history_open
						UNION ALL SELECT target_id, CASE WHEN opened_at <> '' THEN opened_at ELSE at END FROM history_events)
					GROUP BY target_id) f ON f.target_id = e.target_id AND f.at = e.at
				WHERE e.kind = 'new' GROUP BY e.target_id`,
			`UPDATE history_events SET kind = 'listed' WHERE kind = 'new' AND EXISTS (SELECT 1 FROM first_scans f WHERE f.target_id = history_events.target_id AND f.at = history_events.at)`,
			`INSERT INTO history_events(at, kind, target_id, target_name, project, vuln_id, priority, relevance, kev, count, count_relevant)
				SELECT at, 'added', target_id, name, project, '', prio, 'relevant', kev, n, rel FROM first_scans`,
			`DROP TABLE first_scans`,
		} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		return nil
	})
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}
