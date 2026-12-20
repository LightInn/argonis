package store

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/bump"
)

const latestVersionsSchema = `
CREATE TABLE IF NOT EXISTS latest_versions (
	scope TEXT NOT NULL,
	kind TEXT NOT NULL,
	name TEXT NOT NULL,
	current TEXT NOT NULL,
	latest TEXT NOT NULL,
	checked_at TEXT NOT NULL,
	PRIMARY KEY (scope, kind, name, current)
);
`

// LatestVersion est le résultat d'une vérification de version d'un composant qui tourne : la
// dernière version connue pour la version en cours. Contrairement à Bump, il existe aussi quand
// le composant est déjà à jour (Latest == Current) : c'est ce qui permet de dire « à jour »
// plutôt que « inconnu ». Il ne dit jamais où la version est écrite.
type LatestVersion struct {
	Kind      string // image ou helm
	Name      string // image sans tag, ou nom du chart
	Current   string
	Latest    string
	CheckedAt time.Time
}

func lvKey(kind, name, current string) string {
	if kind == "helm" {
		name = chartKey(name)
	} else {
		name = NormImage(name)
	}
	return kind + "|" + name + "|" + current
}

// FloatingRef : la « version en cours » sous laquelle se range la vérification d'un tag flottant
// (latest, stable…) : le tag et le condensat de l'image qui tourne. Latest lui est égal quand le
// tag désigne encore cette image dans le registre, et vaut FloatingStale(tag) sinon.
func FloatingRef(tag, digest string) string { return tag + "@" + digest }

// FloatingStale : la « dernière version » d'un tag flottant qui désigne désormais une autre image.
func FloatingStale(tag string) string { return tag + "@plus-récente" }

// IsFloatingTag : un tag qui ne porte pas de version (latest, stable, main, musl…) ou pas de tag.
func IsFloatingTag(tag string) bool {
	_, ok := bump.ParseVersion(tag)
	return !ok
}

// RunningDigest : une image qui tourne et son condensat de registre.
type RunningDigest struct{ Image, Digest string }

// RunningDigests : les images des conteneurs présents dont le condensat de registre est connu,
// hors celles que vous construisez (mêmes cibles que RunningImages).
func (s *Store) RunningDigests(ctx context.Context) ([]RunningDigest, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT image, image_digest FROM targets
		WHERE present = 1 AND kind = 'container' AND image <> '' AND image_digest <> '' AND coolify_git = '' AND own = 0 ORDER BY image, image_digest`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RunningDigest
	for rows.Next() {
		var r RunningDigest
		if err := rows.Scan(&r.Image, &r.Digest); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ReplaceLatestVersions remplace les vérifications d'un périmètre.
func (s *Store) ReplaceLatestVersions(ctx context.Context, scope string, rows []LatestVersion) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM latest_versions WHERE scope=?`, scope); err != nil {
			return err
		}
		for _, r := range rows {
			at := r.CheckedAt
			if at.IsZero() {
				at = time.Now()
			}
			if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO latest_versions(scope, kind, name, current, latest, checked_at) VALUES (?, ?, ?, ?, ?, ?)`,
				scope, r.Kind, r.Name, r.Current, r.Latest, at.UTC().Format(time.RFC3339)); err != nil {
				return err
			}
		}
		return nil
	})
}

// LatestVersions liste les vérifications d'un périmètre.
func (s *Store) LatestVersions(ctx context.Context, scope string) ([]LatestVersion, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT kind, name, current, latest, checked_at FROM latest_versions WHERE scope=?`, scope)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LatestVersion
	for rows.Next() {
		var r LatestVersion
		var at string
		if err := rows.Scan(&r.Kind, &r.Name, &r.Current, &r.Latest, &at); err != nil {
			return nil, err
		}
		r.CheckedAt = ParseTime(at)
		out = append(out, r)
	}
	return out, rows.Err()
}

// latestVersionIndex : toutes les vérifications, par genre, nom normalisé et version en cours.
func (s *Store) latestVersionIndex(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT kind, name, current, latest FROM latest_versions`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, n, c, l string
		if err := rows.Scan(&k, &n, &c, &l); err != nil {
			return nil, err
		}
		out[lvKey(k, n, c)] = l
	}
	return out, rows.Err()
}

// ChartRef : un chart Helm qui tourne, avec la version installée.
type ChartRef struct{ Name, Version string }

// RunningCharts : les charts Helm des cibles présentes (hors plateforme comprise : traefik, grafana
// de la pile de supervision… sont des charts d'éditeurs comme les autres), sans version vide.
func (s *Store) RunningCharts(ctx context.Context) ([]ChartRef, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT deploy FROM targets WHERE present = 1 AND kind = 'container' AND deploy <> '' AND coolify_git = '' AND own = 0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[ChartRef]bool{}
	var out []ChartRef
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		d := parseDeploy(raw)
		if d == nil || d.Chart == "" || d.ChartVersion == "" || strings.Contains(d.Chart, "/") {
			continue
		}
		c := ChartRef{d.Chart, d.ChartVersion}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out, rows.Err()
}
