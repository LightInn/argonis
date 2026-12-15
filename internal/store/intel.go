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
func backfillVulnCVEs(db *sql.DB) error {
	_, err := db.Exec(`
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
		st, err := tx.PrepareContext(ctx, `INSERT OR REPLACE INTO kev(cve, name, added, due, ransomware) VALUES (?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer st.Close()
		for _, e := range entries {
			if _, err := st.ExecContext(ctx, e.CVE, e.Name, e.Added, e.Due, e.Ransomware); err != nil {
				return err
			}
		}
		return setFeed(ctx, tx, "kev", "", len(entries))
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
		return setFeed(ctx, tx, "epss", "", n)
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
ORDER BY vc.cve`, cutoff)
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
	_, err := s.db.ExecContext(ctx, `INSERT INTO feeds(name, error) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET error=excluded.error`, name, msg)
	return err
}

func setFeed(ctx context.Context, tx *sql.Tx, name, msg string, count int) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO feeds(name, fetched_at, error, count) VALUES (?, ?, ?, ?)
ON CONFLICT(name) DO UPDATE SET fetched_at=excluded.fetched_at, error=excluded.error, count=excluded.count`, name, now(), msg, count)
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

// priorityExpr calcule la priorité (0 à 100) d'un constat :
//   - gravité CVSS × 4 (40 au plus ; à défaut de score, une valeur par niveau) ;
//   - +30 si la faille est dans le catalogue KEV (exploitée en vrai) ;
//   - jusqu'à +20 selon la probabilité EPSS (plein à 50 %) ;
//   - +10 si la cible est exposée (port public ou domaine Coolify) ;
//   - +10 si la cible est marquée critique, -15 si elle est marquée faible.
const priorityExpr = `MAX(0, MIN(100, CAST(ROUND(
	(CASE WHEN score > 0 THEN score ELSE CASE severity
		WHEN 'CRITICAL' THEN 9.5 WHEN 'HIGH' THEN 7.5 WHEN 'MEDIUM' THEN 5 WHEN 'LOW' THEN 2.5 ELSE 4 END END) * 4
	+ CASE WHEN kev IS NOT NULL THEN 30 ELSE 0 END
	+ 20 * MIN(1.0, COALESCE(epss, 0) / 0.5)
	+ exposed * 10
	+ CASE criticality WHEN 'critique' THEN 10 WHEN 'faible' THEN -15 ELSE 0 END) AS INTEGER)))`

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
		var rank int
		err := s.db.QueryRowContext(ctx, `SELECT rank FROM notifications WHERE hook=? AND target_id=? AND vuln_id=? AND package=?`,
			append([]any{hook}, notifKey(f)...)...).Scan(&rank)
		switch {
		case err == sql.ErrNoRows:
			out = append(out, f)
		case err != nil:
			return nil, err
		case rank < levelRank(f.Level()):
			out = append(out, f)
		}
	}
	return out, nil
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
