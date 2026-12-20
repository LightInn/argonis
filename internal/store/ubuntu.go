package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/LightInn/argonis/internal/intel"
)

// Suivi de sécurité d'Ubuntu : lu CVE par CVE (voir intel.UbuntuTracker), seulement pour les
// failles sans correctif des paquets Ubuntu de l'inventaire. distro_checked garde la date de
// chaque lecture : une CVE n'est relue qu'après UbuntuMaxAge, et chaque tour en lit au plus
// une poignée.
const ubuntuSchema = `
CREATE TABLE IF NOT EXISTS distro_checked (
	feed TEXT NOT NULL,
	cve TEXT NOT NULL,
	checked_at TEXT NOT NULL,
	PRIMARY KEY (feed, cve)
);
`

// FeedUbuntu : nom de la source du suivi de sécurité d'Ubuntu (feeds, distro_checked).
const FeedUbuntu = "ubuntu_tracker"

// UbuntuEcosystems : les versions d'Ubuntu présentes dans l'inventaire (« Ubuntu:24.04 »).
func (s *Store) UbuntuEcosystems(ctx context.Context) ([]string, error) {
	return s.ecosystemsLike(ctx, "Ubuntu:%")
}

func (s *Store) ecosystemsLike(ctx context.Context, like string) ([]string, error) {
	var out []string
	err := s.each(ctx, `SELECT DISTINCT ecosystem FROM packages WHERE ecosystem LIKE ?`, func(r *sql.Rows) error {
		var e string
		if err := r.Scan(&e); err != nil {
			return err
		}
		out = append(out, e)
		return nil
	}, like)
	return out, err
}

// UbuntuToCheck : au plus limit CVE sans correctif de paquets Ubuntu, jamais lues ou lues
// avant olderThan, les jamais lues d'abord.
func (s *Store) UbuntuToCheck(ctx context.Context, olderThan time.Time, limit int) ([]string, error) {
	var out []string
	err := s.each(ctx, `SELECT vc.cve, MAX(COALESCE(dc.checked_at, '')) AS at
FROM package_vulns pv
JOIN vuln_cves vc ON vc.vuln_id = pv.vuln_id
LEFT JOIN distro_checked dc ON dc.feed = ? AND dc.cve = vc.cve
WHERE pv.ecosystem LIKE 'Ubuntu:%' AND pv.fixed = ''
GROUP BY vc.cve
HAVING at < ?
ORDER BY at, vc.cve
LIMIT ?`, func(r *sql.Rows) error {
		var cve, at string
		if err := r.Scan(&cve, &at); err != nil {
			return err
		}
		out = append(out, cve)
		return nil
	}, FeedUbuntu, olderThan.UTC().Format(time.RFC3339), limit)
	return out, err
}

// SaveUbuntuStatus remplace les décisions d'Ubuntu pour une CVE et note sa lecture.
func (s *Store) SaveUbuntuStatus(ctx context.Context, cve string, sts []intel.DistroStatus, at time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM distro_status WHERE cve = ? AND ecosystem LIKE 'Ubuntu:%'`, cve); err != nil {
			return err
		}
		for _, d := range sts {
			if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO distro_status(ecosystem, source, cve, status, note) VALUES (?, ?, ?, ?, ?)`,
				d.Ecosystem, d.Source, d.CVE, d.Status, d.Note); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO distro_checked(feed, cve, checked_at) VALUES (?, ?, ?)`,
			FeedUbuntu, cve, at.UTC().Format(time.RFC3339))
		return err
	})
}

// UbuntuDone note la fin d'un tour de lecture (n décisions en base) dans feeds.
func (s *Store) UbuntuDone(ctx context.Context) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM distro_status WHERE ecosystem LIKE 'Ubuntu:%'`).Scan(&n); err != nil {
			return err
		}
		return setFeed(ctx, tx, FeedUbuntu, n)
	})
}

// ClearUbuntuStatus oublie les décisions et les lectures d'Ubuntu (source coupée).
func (s *Store) ClearUbuntuStatus(ctx context.Context) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{
			`DELETE FROM distro_status WHERE ecosystem LIKE 'Ubuntu:%'`,
			`DELETE FROM distro_checked WHERE feed = '` + FeedUbuntu + `'`,
			`DELETE FROM feeds WHERE name = '` + FeedUbuntu + `'`,
		} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		return nil
	})
}
