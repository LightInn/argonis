package store

import (
	"context"
	"database/sql"

	"github.com/LightInn/argonis/internal/intel"
)

// Décisions des distributions sur leurs failles non corrigées (suivi de sécurité de Debian :
// no-dsa, ignored, postponed, end-of-life), mises en cache par le collecteur comme KEV et
// EPSS. ecosystem est celui d'OSV (« Debian:13 »), source le paquet source.
const distroSchema = `
CREATE TABLE IF NOT EXISTS distro_status (
	ecosystem TEXT NOT NULL,
	source TEXT NOT NULL,
	cve TEXT NOT NULL,
	status TEXT NOT NULL,
	note TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (ecosystem, source, cve)
);
`

// FeedDebian : nom de la source du suivi de sécurité de Debian dans la table feeds.
const FeedDebian = "debian_tracker"

// DebianEcosystems : les versions de Debian présentes dans l'inventaire (« Debian:13 »).
func (s *Store) DebianEcosystems(ctx context.Context) ([]string, error) {
	var out []string
	err := s.each(ctx, `SELECT DISTINCT ecosystem FROM packages WHERE ecosystem LIKE 'Debian:%'`, func(r *sql.Rows) error {
		var e string
		if err := r.Scan(&e); err != nil {
			return err
		}
		out = append(out, e)
		return nil
	})
	return out, err
}

// ReplaceDistroStatus remplace les décisions des versions lues et note la source à jour.
func (s *Store) ReplaceDistroStatus(ctx context.Context, ecosystems []string, sts []intel.DistroStatus) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, e := range ecosystems {
			if _, err := tx.ExecContext(ctx, `DELETE FROM distro_status WHERE ecosystem = ?`, e); err != nil {
				return err
			}
		}
		stmt, err := tx.PrepareContext(ctx, `INSERT OR REPLACE INTO distro_status(ecosystem, source, cve, status, note) VALUES (?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, d := range sts {
			if _, err := stmt.ExecContext(ctx, d.Ecosystem, d.Source, d.CVE, d.Status, d.Note); err != nil {
				return err
			}
		}
		return setFeed(ctx, tx, FeedDebian, len(sts))
	})
}

// ClearDistroStatus oublie les décisions de Debian (source coupée par le réglage).
func (s *Store) ClearDistroStatus(ctx context.Context) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM distro_status WHERE ecosystem LIKE 'Debian:%'`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM feeds WHERE name = ?`, FeedDebian)
		return err
	})
}

// distroKey : une décision s'applique à un paquet source d'une version, pour une faille.
type distroKey struct{ ecosystem, source, vuln string }

// distroNote : la décision de la distribution, telle que l'instantané la passe à la pertinence.
type distroNote struct{ status, note string }

// loadDistroStatus : les décisions qui touchent une faille rencontrée, par paquet source.
func (s *Store) loadDistroStatus(ctx context.Context) (map[distroKey]distroNote, error) {
	out := map[distroKey]distroNote{}
	err := s.each(ctx, `SELECT d.ecosystem, d.source, vc.vuln_id, d.status, d.note FROM distro_status d
JOIN vuln_cves vc ON vc.cve = d.cve`, func(r *sql.Rows) error {
		var k distroKey
		var n distroNote
		if err := r.Scan(&k.ecosystem, &k.source, &k.vuln, &n.status, &n.note); err != nil {
			return err
		}
		out[k] = n
		return nil
	})
	return out, err
}
