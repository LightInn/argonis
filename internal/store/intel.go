package store

import (
	"context"
	"database/sql"
	"net/netip"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/intel"
)

const intelSchema = `
CREATE TABLE IF NOT EXISTS vuln_cves (
	vuln_id TEXT NOT NULL,
	cve TEXT NOT NULL,
	PRIMARY KEY (vuln_id, cve)
);
CREATE INDEX IF NOT EXISTS vuln_cves_cve ON vuln_cves(cve);
CREATE TABLE IF NOT EXISTS kev (
	cve TEXT PRIMARY KEY,
	name TEXT NOT NULL DEFAULT '',
	added TEXT NOT NULL DEFAULT '',
	due TEXT NOT NULL DEFAULT '',
	ransomware INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS epss (
	cve TEXT PRIMARY KEY,
	score REAL NOT NULL,
	percentile REAL NOT NULL,
	date TEXT NOT NULL DEFAULT '',
	fetched_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notifications (
	hook TEXT NOT NULL,
	target_id TEXT NOT NULL,
	vuln_id TEXT NOT NULL,
	package TEXT NOT NULL,
	rank INTEGER NOT NULL,
	sent_at TEXT NOT NULL,
	PRIMARY KEY (hook, target_id, vuln_id, package)
);
CREATE TABLE IF NOT EXISTS notified_gestures (
	hook TEXT NOT NULL,
	gesture TEXT NOT NULL,
	rank INTEGER NOT NULL,
	sent_at TEXT NOT NULL,
	PRIMARY KEY (hook, gesture)
);
CREATE TABLE IF NOT EXISTS nvd (
	cve TEXT PRIMARY KEY,
	severity TEXT NOT NULL DEFAULT '',
	score REAL NOT NULL DEFAULT 0,
	vector TEXT NOT NULL DEFAULT '',
	checked_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS feeds (
	name TEXT PRIMARY KEY,
	fetched_at TEXT NOT NULL DEFAULT '',
	error TEXT NOT NULL DEFAULT '',
	count INTEGER NOT NULL DEFAULT 0
);
`

// Exposed indique si une cible est joignable depuis l'extérieur : un port publié
// sur une autre adresse que la boucle locale, ou un domaine déclaré dans Coolify.
func Exposed(ports []string, fqdn string) bool {
	if strings.TrimSpace(fqdn) != "" {
		return true
	}
	for _, p := range ports { // "0.0.0.0:443->443/tcp", "[::1]:8080->80/tcp"
		hostSide, _, _ := strings.Cut(p, "->")
		i := strings.LastIndex(hostSide, ":")
		if i < 0 {
			return true
		}
		ip, err := netip.ParseAddr(strings.Trim(hostSide[:i], "[]"))
		if err == nil && ip.IsLoopback() {
			continue
		}
		return true
	}
	return false
}

func setVulnCVEs(ctx context.Context, tx *sql.Tx, id string, cves []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM vuln_cves WHERE vuln_id=?`, id); err != nil {
		return err
	}
	for _, c := range cves {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO vuln_cves(vuln_id, cve) VALUES (?, ?)`, id, c); err != nil {
			return err
		}
	}
	return nil
}

// backfillVulnCVEs remplit vuln_cves pour une base créée avant son introduction.
func backfillVulnCVEs(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, `
WITH RECURSIVE split(id, cve, rest) AS (
	SELECT id, '', cves || ',' FROM vulns WHERE cves <> '' AND id NOT IN (SELECT vuln_id FROM vuln_cves)
	UNION ALL
	SELECT id, substr(rest, 1, instr(rest, ',') - 1), substr(rest, instr(rest, ',') + 1) FROM split WHERE rest <> ''
)
INSERT OR IGNORE INTO vuln_cves(vuln_id, cve) SELECT id, cve FROM split WHERE cve <> ''`)
	return err
}

// ReplaceKEV remplace le catalogue KEV.
func (s *Store) ReplaceKEV(ctx context.Context, entries []intel.KEV) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM kev`); err != nil {
			return err
		}
		st, err := tx.PrepareContext(ctx, `INSERT OR REPLACE INTO kev(cve, name, vendor, product, added, due, ransomware) VALUES (?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer st.Close()
		for _, e := range entries {
			if _, err := st.ExecContext(ctx, e.CVE, e.Name, e.Vendor, e.Product, e.Added, e.Due, e.Ransomware); err != nil {
				return err
			}
		}
		return setFeed(ctx, tx, "kev", len(entries))
	})
}

// SaveEPSS enregistre des scores EPSS. Les CVE demandées sans score sont notées à 0
// pour ne pas être redemandées avant la prochaine actualisation.
func (s *Store) SaveEPSS(ctx context.Context, asked []string, scores []intel.EPSS) error {
	ts := now()
	return s.tx(ctx, func(tx *sql.Tx) error {
		got := map[string]bool{}
		for _, e := range scores {
			got[e.CVE] = true
			if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO epss(cve, score, percentile, date, fetched_at) VALUES (?, ?, ?, ?, ?)`,
				e.CVE, e.Score, e.Percentile, e.Date, ts); err != nil {
				return err
			}
		}
		for _, c := range asked {
			if got[c] {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO epss(cve, score, percentile, fetched_at) VALUES (?, 0, 0, ?)
ON CONFLICT(cve) DO UPDATE SET fetched_at=excluded.fetched_at`, c, ts); err != nil {
				return err
			}
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM epss WHERE score > 0`).Scan(&n); err != nil {
			return err
		}
		return setFeed(ctx, tx, "epss", n)
	})
}

// CVEsForEPSS liste les CVE des failles présentes dont le score EPSS manque ou date
// de plus de maxAge.
func (s *Store) CVEsForEPSS(ctx context.Context, maxAge time.Duration) ([]string, error) {
	cutoff := time.Now().UTC().Add(-maxAge).Format(time.RFC3339)
	rows, err := s.db.QueryContext(ctx, `
SELECT DISTINCT vc.cve FROM vuln_cves vc
JOIN package_vulns pv ON pv.vuln_id = vc.vuln_id
JOIN packages p ON p.ecosystem = pv.ecosystem AND p.name = pv.name AND p.version = pv.version
JOIN targets t ON t.source = p.source AND t.present = 1
LEFT JOIN epss e ON e.cve = vc.cve
WHERE e.cve IS NULL OR e.fetched_at < ?
UNION
SELECT DISTINCT r.cve FROM cpe_ranges r LEFT JOIN epss e ON e.cve = r.cve
WHERE e.cve IS NULL OR e.fetched_at < ?
ORDER BY 1`, cutoff, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Feed est l'état d'une source de renseignement.
type Feed struct {
	Name      string
	FetchedAt time.Time
	Error     string
	Count     int
}

// Feeds renvoie l'état des sources KEV et EPSS.
func (s *Store) Feeds(ctx context.Context) (map[string]Feed, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, fetched_at, error, count FROM feeds`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Feed{}
	for rows.Next() {
		var f Feed
		var at string
		if err := rows.Scan(&f.Name, &at, &f.Error, &f.Count); err != nil {
			return nil, err
		}
		f.FetchedAt = ParseTime(at)
		out[f.Name] = f
	}
	return out, rows.Err()
}

// FeedError note l'échec d'une actualisation sans effacer la dernière réussite.
func (s *Store) FeedError(ctx context.Context, name, msg string) error {
	_, err := s.exec(ctx, `INSERT INTO feeds(name, error) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET error=excluded.error`, name, msg)
	return err
}

// setFeed note un téléchargement réussi : l'erreur précédente s'efface.
func setFeed(ctx context.Context, tx *sql.Tx, name string, count int) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO feeds(name, fetched_at, error, count) VALUES (?, ?, ?, ?)
ON CONFLICT(name) DO UPDATE SET fetched_at=excluded.fetched_at, error=excluded.error, count=excluded.count`, name, now(), "", count)
	return err
}

// Niveaux de priorité, du plus pressant au moins pressant.
const (
	PriorityUrgent = "urgent"
	PriorityHigh   = "haute"
	PriorityMedium = "moyenne"
	PriorityLow    = "basse"
)

// PriorityLevel range un score de priorité (0 à 100).
func PriorityLevel(p int) string {
	switch {
	case p >= 70:
		return PriorityUrgent
	case p >= 50:
		return PriorityHigh
	case p >= 30:
		return PriorityMedium
	}
	return PriorityLow
}

// MinPriority est le score minimal d'un niveau ("" : 0).
func MinPriority(level string) int {
	switch level {
	case PriorityUrgent:
		return 70
	case PriorityHigh:
		return 50
	case PriorityMedium:
		return 30
	}
	return 0
}

func levelRank(level string) int {
	switch level {
	case PriorityUrgent:
		return 4
	case PriorityHigh:
		return 3
	case PriorityMedium:
		return 2
	}
	return 1
}

func notifKey(f Finding) []any {
	return []any{f.TargetID, f.VulnID, f.Ecosystem + "/" + f.Package + "@" + f.Version}
}

// Unnotified garde les constats jamais signalés à cette destination, ou signalés
// à un niveau de priorité plus bas.
func (s *Store) Unnotified(ctx context.Context, hook string, fs []Finding) ([]Finding, error) {
	var out []Finding
	for _, f := range fs {
		// Par faille et non par cible : un nouvel environnement (slot, pod, réplique) qui porte
		// une faille déjà signalée ne la signale pas de nouveau. Seul un niveau plus haut le fait.
		var rank sql.NullInt64
		if err := s.db.QueryRowContext(ctx, `SELECT MAX(rank) FROM notifications WHERE hook=? AND vuln_id=?`, hook, f.VulnID).Scan(&rank); err != nil {
			return nil, err
		}
		if !rank.Valid || int(rank.Int64) < levelRank(f.Level()) {
			out = append(out, f)
		}
	}
	return out, nil
}

// LastNotified donne la date du dernier envoi à cette destination : une faille, ou un geste
// annoncé sans faille (base ouverte sur Internet).
func (s *Store) LastNotified(ctx context.Context, hook string) (time.Time, bool, error) {
	var ts sql.NullString
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(t) FROM (SELECT MAX(sent_at) AS t FROM notifications WHERE hook=?
UNION ALL SELECT MAX(sent_at) FROM notified_gestures WHERE hook=?)`, hook, hook).Scan(&ts); err != nil {
		return time.Time{}, false, err
	}
	if !ts.Valid {
		return time.Time{}, false, nil
	}
	if t, err := time.Parse(time.RFC3339, ts.String); err == nil {
		return t, true, nil
	}
	return time.Time{}, false, nil // date illisible : comme si rien n'avait été envoyé
}

// MarkNotified note les constats signalés à cette destination.
func (s *Store) MarkNotified(ctx context.Context, hook string, fs []Finding) error {
	ts := now()
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, f := range fs {
			args := append([]any{hook}, notifKey(f)...)
			if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO notifications(hook, target_id, vuln_id, package, rank, sent_at)
VALUES (?, ?, ?, ?, ?, ?)`, append(args, levelRank(f.Level()), ts)...); err != nil {
				return err
			}
		}
		// Les traces des cibles disparues sont oubliées au bout de 90 jours.
		_, err := tx.ExecContext(ctx, `DELETE FROM notifications WHERE sent_at < ? AND target_id NOT IN (SELECT id FROM targets)`,
			time.Now().UTC().Add(-90*24*time.Hour).Format(time.RFC3339))
		return err
	})
}

// GestureKeys rend la fonction qui donne, pour un constat, le geste du plan d'action qui le
// corrige (Action.ID, ou l'un de ses Action.Merged), ou qui en réduit l'exposition quand aucun
// correctif n'est publié. Elle range les constats comme le plan (services de l'hôte compris), sur
// l'instantané courant.
func (s *Store) GestureKeys(ctx context.Context) (func(f *Finding) string, error) {
	sn, err := s.snap(ctx)
	if err != nil {
		return nil, err
	}
	return func(f *Finding) string {
		if f.Fixed == "" {
			return sn.mitigateKeyOf(f)
		}
		k, _ := actionKeyOf(sn, f)
		return k
	}, nil
}

// GesturesNotified : les gestes déjà annoncés à cette destination, avec le niveau annoncé.
func (s *Store) GesturesNotified(ctx context.Context, hook string) (map[string]int, error) {
	out := map[string]int{}
	err := s.each(ctx, `SELECT gesture, rank FROM notified_gestures WHERE hook = ?`, func(r *sql.Rows) error {
		var g string
		var rank int
		if err := r.Scan(&g, &rank); err != nil {
			return err
		}
		out[g] = rank
		return nil
	}, hook)
	return out, err
}

// MarkGestures note les gestes annoncés à cette destination (geste → niveau).
func (s *Store) MarkGestures(ctx context.Context, hook string, sent map[string]int) error {
	ts := now()
	return s.tx(ctx, func(tx *sql.Tx) error {
		for g, rank := range sent {
			if _, err := tx.ExecContext(ctx, `INSERT INTO notified_gestures(hook, gesture, rank, sent_at) VALUES (?, ?, ?, ?)
ON CONFLICT(hook, gesture) DO UPDATE SET rank = MAX(rank, excluded.rank), sent_at = excluded.sent_at`, hook, g, rank, ts); err != nil {
				return err
			}
		}
		return nil
	})
}

// ForgetGestures oublie les gestes annoncés que keep ne garde pas (geste et date de son
// annonce) : fait puis revenu, un geste est de nouveau annoncé.
func (s *Store) ForgetGestures(ctx context.Context, hook string, keep func(gesture string, sent time.Time) bool) error {
	var drop []string
	err := s.each(ctx, `SELECT gesture, sent_at FROM notified_gestures WHERE hook = ?`, func(r *sql.Rows) error {
		var g, at string
		if err := r.Scan(&g, &at); err != nil {
			return err
		}
		if !keep(g, ParseTime(at)) {
			drop = append(drop, g)
		}
		return nil
	}, hook)
	if err != nil {
		return err
	}
	for _, g := range drop {
		if _, err := s.exec(ctx, `DELETE FROM notified_gestures WHERE hook = ? AND gesture = ?`, hook, g); err != nil {
			return err
		}
	}
	return nil
}

// LevelRank : le rang d'un niveau de priorité (urgent 4 … basse 1), pour comparer deux annonces.
func LevelRank(level string) int { return levelRank(level) }

// CVEsForNVD liste au plus limit CVE de failles présentes sans score CVSS, que le NIST
// n'a pas été interrogé à leur sujet depuis maxAge (ou dont on n'a pas encore la
// description). Les plus récentes d'abord.
func (s *Store) CVEsForNVD(ctx context.Context, maxAge time.Duration, limit int) ([]string, error) {
	cutoff := time.Now().UTC().Add(-maxAge).Format(time.RFC3339)
	var out []string
	err := s.each(ctx, `
SELECT DISTINCT vc.cve FROM vuln_cves vc
JOIN vulns v ON v.id = vc.vuln_id AND v.score = 0
JOIN package_vulns pv ON pv.vuln_id = vc.vuln_id
LEFT JOIN nvd n ON n.cve = vc.cve
WHERE (n.cve IS NULL OR ((n.score = 0 OR n.description = '') AND n.checked_at < ?))
	AND EXISTS (SELECT 1 FROM packages p JOIN targets t ON t.source = p.source AND t.present = 1
		WHERE p.ecosystem = pv.ecosystem AND p.name = pv.name AND p.version = pv.version)
ORDER BY vc.cve DESC LIMIT ?`, func(r *sql.Rows) error {
		var c string
		if err := r.Scan(&c); err != nil {
			return err
		}
		out = append(out, c)
		return nil
	}, cutoff, limit)
	return out, err
}

// SaveNVD enregistre les scores du NIST (score nul : pas encore analysée, redemandée plus tard).
func (s *Store) SaveNVD(ctx context.Context, scores []intel.CVSS) error {
	if len(scores) == 0 {
		return nil
	}
	ts := now()
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, c := range scores {
			if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO nvd(cve, severity, score, vector, description, checked_at) VALUES (?, ?, ?, ?, ?, ?)`,
				c.CVE, c.Severity, c.Score, c.Vector, c.Description, ts); err != nil {
				return err
			}
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM nvd WHERE score > 0`).Scan(&n); err != nil {
			return err
		}
		return setFeed(ctx, tx, "nvd", n)
	})
}

// VulnIDForCVE renvoie l'identifiant d'une fiche encore en base qui porte ce numéro CVE (une
// fiche GHSA citée par son CVE, la fiche du CVE demandé en minuscules…) ; sql.ErrNoRows si
// aucune ne le porte. Seulement une fiche présente : celle d'une faille purgée, dont
// vuln_cves gardait la trace, renvoyait vers elle-même, en boucle.
// Pour un accès limité à un dossier, seulement une fiche que GetVuln lui ouvre.
func (s *Store) VulnIDForCVE(ctx context.Context, sc Scope, cve string) (string, error) {
	var ids []string
	err := s.each(ctx, `SELECT vc.vuln_id FROM vuln_cves vc JOIN vulns v ON v.id = vc.vuln_id
		WHERE vc.cve=? ORDER BY vc.vuln_id`, func(r *sql.Rows) error {
		var id string
		err := r.Scan(&id)
		ids = append(ids, id)
		return err
	}, cve)
	if err != nil {
		return "", err
	}
	for _, id := range ids {
		if ok, err := s.vulnInScope(ctx, sc, id); err != nil || ok {
			return id, err
		}
	}
	return "", sql.ErrNoRows
}
