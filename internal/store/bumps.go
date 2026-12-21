package store

import (
	"context"
	"database/sql"
	"time"
)

const bumpsSchema = `
CREATE TABLE IF NOT EXISTS bumps (
	id TEXT PRIMARY KEY,
	scope TEXT NOT NULL,
	repo TEXT NOT NULL DEFAULT '',
	file TEXT NOT NULL DEFAULT '',
	line INTEGER NOT NULL DEFAULT 0,
	kind TEXT NOT NULL,
	name TEXT NOT NULL,
	registry TEXT NOT NULL DEFAULT '',
	constraint_op TEXT NOT NULL DEFAULT '',
	current TEXT NOT NULL,
	latest TEXT NOT NULL,
	type TEXT NOT NULL DEFAULT '',
	floating INTEGER NOT NULL DEFAULT 0,
	source_url TEXT NOT NULL DEFAULT '',
	url TEXT NOT NULL DEFAULT '',
	notes TEXT NOT NULL DEFAULT '',
	first_seen TEXT NOT NULL,
	checked_at TEXT NOT NULL,
	ignored INTEGER NOT NULL DEFAULT 0,
	link TEXT NOT NULL DEFAULT '',
	owner TEXT NOT NULL DEFAULT '',
	namespace TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS bumps_scope ON bumps(scope);
`

// Clés de meta de la surveillance des versions.
const (
	MetaBumpRequest   = "bump_request"
	MetaRepoSig       = "repo_sig" // empreinte de la liste des dépôts : un changement relance le scan
	MetaBumpCheckedAt = "bump_checked_at"
	MetaBumpState     = "bump_state"
	MetaBumpMessage   = "bump_message"
	MetaPRSyncedAt    = "pr_synced_at"
	MetaPRMessage     = "pr_message"
	MetaConnTest      = "connector_test_request"
	MetaConnTestRes   = "connector_test_result"
	MetaRepoCount     = "repo_count"  // nombre de dépôts connectés, publié par le collecteur
	MetaRunningSig    = "running_sig" // images en cours lors de la dernière vérification des conteneurs

	// MetaRepoKeys : les dépôts connectés (« hôte/chemin », voir RepoURLKey), un par ligne, groupes
	// développés, publiés par le collecteur à chaque passage.
	MetaRepoKeys = "repo_keys"
)

// Bump est une mise à jour disponible d'un composant.
type Bump struct {
	ID         string
	Scope      string // dépôt surveillé, ou « conteneurs »
	Repo       string
	File       string
	Line       int
	Kind       string
	Name       string
	Registry   string
	Constraint string
	Current    string
	Latest     string
	Type       string // major, minor, patch, other
	Floating   bool   // version flottante (latest) : à épingler
	SourceURL  string
	URL        string
	Notes      string
	FirstSeen  time.Time
	CheckedAt  time.Time
	Ignored    bool
	Link       string // adresse web de la ligne dans le dépôt, si on la connaît
	Owner      string // objet qui porte la version (HelmRelease, Deployment…)
	Namespace  string // son espace de noms
}

// ReplaceBumps remplace les mises à jour d'un périmètre. La date de première détection
// et l'état « ignoré » survivent tant que la même mise à jour reste disponible.
func (s *Store) ReplaceBumps(ctx context.Context, scope string, bumps []Bump) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		ts := now()
		keep := map[string]bool{}
		for _, b := range bumps {
			keep[b.ID] = true
			_, err := tx.ExecContext(ctx, `
INSERT INTO bumps(id, scope, repo, file, line, kind, name, registry, constraint_op, current, latest, type, floating, source_url, url, notes, first_seen, checked_at, link, owner, namespace)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET line=excluded.line, link=excluded.link, owner=excluded.owner, namespace=excluded.namespace, current=excluded.current, type=excluded.type, floating=excluded.floating,
	source_url=excluded.source_url, url=excluded.url, notes=excluded.notes, checked_at=excluded.checked_at,
	ignored = CASE WHEN bumps.latest = excluded.latest THEN bumps.ignored ELSE 0 END,
	first_seen = CASE WHEN bumps.latest = excluded.latest THEN bumps.first_seen ELSE excluded.first_seen END,
	latest=excluded.latest`,
				b.ID, scope, b.Repo, b.File, b.Line, b.Kind, b.Name, b.Registry, b.Constraint, b.Current, b.Latest, b.Type,
				b.Floating, b.SourceURL, b.URL, b.Notes, ts, ts, b.Link, b.Owner, b.Namespace)
			if err != nil {
				return err
			}
		}
		drop, err := idsNotIn(ctx, tx, keep, `SELECT id FROM bumps WHERE scope=?`, scope)
		if err != nil {
			return err
		}
		return execEach(ctx, tx, drop, `DELETE FROM bumps WHERE id=?`)
	})
}

// Bumps liste les mises à jour disponibles, les plus importantes d'abord.
func (s *Store) Bumps(ctx context.Context, withIgnored bool) ([]Bump, error) {
	q := `SELECT id, scope, repo, file, line, kind, name, registry, constraint_op, current, latest, type, floating, source_url, url, notes, first_seen, checked_at, ignored, link, owner, namespace
		FROM bumps WHERE (? OR ignored = 0)
		ORDER BY CASE type WHEN 'major' THEN 0 WHEN 'minor' THEN 1 WHEN 'patch' THEN 2 ELSE 3 END, scope, name`
	rows, err := s.db.QueryContext(ctx, q, withIgnored)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Bump
	for rows.Next() {
		var b Bump
		var first, checked string
		if err := rows.Scan(&b.ID, &b.Scope, &b.Repo, &b.File, &b.Line, &b.Kind, &b.Name, &b.Registry, &b.Constraint, &b.Current,
			&b.Latest, &b.Type, &b.Floating, &b.SourceURL, &b.URL, &b.Notes, &first, &checked, &b.Ignored, &b.Link, &b.Owner, &b.Namespace); err != nil {
			return nil, err
		}
		b.FirstSeen, b.CheckedAt = ParseTime(first), ParseTime(checked)
		out = append(out, b)
	}
	return out, rows.Err()
}

// SetBumpIgnored écarte (ou rétablit) une mise à jour.
func (s *Store) SetBumpIgnored(ctx context.Context, id string, ignored bool) error {
	res, err := s.exec(ctx, `UPDATE bumps SET ignored=? WHERE id=?`, ignored, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// RunningImages renvoie les images des conteneurs présents qui ne sont pas construits
// depuis un dépôt (ceux-là sont à vous : leurs versions ne viennent pas d'un éditeur).
func (s *Store) RunningImages(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT image FROM targets
		WHERE present = 1 AND kind = 'container' AND image <> '' AND coolify_git = '' AND own = 0 ORDER BY image`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var im string
		if err := rows.Scan(&im); err != nil {
			return nil, err
		}
		out = append(out, im)
	}
	return out, rows.Err()
}

// ConnectorTest est le résultat du test du connecteur de dépôts (jamais de jeton dedans).
type ConnectorTest struct {
	At      time.Time       `json:"at"`
	OK      bool            `json:"ok"`
	Message string          `json:"message"`
	Repos   []ConnectorRepo `json:"repos"`
	PRs     int             `json:"prs"` // PR de Renovate vues
	Pending bool            `json:"pending,omitempty"`
}

// ConnectorRepo : le résultat pour un dépôt.
type ConnectorRepo struct {
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	Message string `json:"message"`
	// Missing : les droits qui manquent au jeton sur ce dépôt (« Contents : Read-only »…).
	Missing []string `json:"missing,omitempty"`
}
