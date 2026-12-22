package store

import (
	"context"
	"database/sql"
	"strconv"
	"strings"
	"time"
)

const repoPRsSchema = `
CREATE TABLE IF NOT EXISTS repo_prs (
	scope TEXT NOT NULL,
	number INTEGER NOT NULL,
	title TEXT NOT NULL DEFAULT '',
	url TEXT NOT NULL DEFAULT '',
	branch TEXT NOT NULL DEFAULT '',
	draft INTEGER NOT NULL DEFAULT 0,
	merged INTEGER NOT NULL DEFAULT 0,
	conflict INTEGER NOT NULL DEFAULT 0,
	ci TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL DEFAULT '',
	merged_at TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (scope, number)
);
CREATE TABLE IF NOT EXISTS repo_pr_changes (
	scope TEXT NOT NULL,
	number INTEGER NOT NULL,
	file TEXT NOT NULL,
	old TEXT NOT NULL DEFAULT '',
	new TEXT NOT NULL DEFAULT '',
	context TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS repo_pr_changes_pr ON repo_pr_changes(scope, number);
`

// RepoPR est une demande de fusion d'un dépôt surveillé (celles de Renovate).
type RepoPR struct {
	Scope                   string // nom du dépôt surveillé
	Number                  int
	Title, URL, Branch      string
	Draft, Merged, Conflict bool
	CI                      string // success, failure, pending ou ""
	UpdatedAt, MergedAt     time.Time
	Changes                 []PRChange
}

// PRChange : une ligne de version modifiée par la PR. Context : les lignes voisines du
// hunk (où se lit le nom de l'image ou du chart).
type PRChange struct{ File, Old, New, Context string }

// ReplaceRepoPRs remplace toutes les PR d'un dépôt : une PR fermée ou trop ancienne disparaît.
func (s *Store) ReplaceRepoPRs(ctx context.Context, scope string, prs []RepoPR) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := logPRs(ctx, tx, scope, prs); err != nil {
			return err
		}
		for _, q := range []string{`DELETE FROM repo_prs WHERE scope=?`, `DELETE FROM repo_pr_changes WHERE scope=?`} {
			if _, err := tx.ExecContext(ctx, q, scope); err != nil {
				return err
			}
		}
		for _, p := range prs {
			if err := insertRepoPR(ctx, tx, scope, p); err != nil {
				return err
			}
		}
		return nil
	})
}

// insertRepoPR écrit une PR et ses changements.
func insertRepoPR(ctx context.Context, tx *sql.Tx, scope string, p RepoPR) error {
	merged := ""
	if !p.MergedAt.IsZero() {
		merged = ts(p.MergedAt)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO repo_prs(scope,number,title,url,branch,draft,merged,conflict,ci,updated_at,merged_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		scope, p.Number, p.Title, p.URL, p.Branch, b2i(p.Draft), b2i(p.Merged), b2i(p.Conflict), p.CI, ts(p.UpdatedAt), merged); err != nil {
		return err
	}
	for _, c := range p.Changes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO repo_pr_changes(scope,number,file,old,new,context) VALUES(?,?,?,?,?,?)`,
			scope, p.Number, c.File, c.Old, c.New, c.Context); err != nil {
			return err
		}
	}
	return nil
}

// RepoPRs rend toutes les PR connues, avec leurs changements.
func (s *Store) RepoPRs(ctx context.Context) ([]RepoPR, error) {
	var out []RepoPR
	idx := map[string]int{}
	if err := eachRow(ctx, s.db, func(rs *sql.Rows) error {
		var p RepoPR
		var draft, merged, conflict int
		var upd, mrg string
		if err := rs.Scan(&p.Scope, &p.Number, &p.Title, &p.URL, &p.Branch, &draft, &merged, &conflict, &p.CI, &upd, &mrg); err != nil {
			return err
		}
		p.Draft, p.Merged, p.Conflict = draft == 1, merged == 1, conflict == 1
		p.UpdatedAt, p.MergedAt = parseTS(upd), parseTS(mrg)
		idx[prKey(p.Scope, p.Number)] = len(out)
		out = append(out, p)
		return nil
	}, `SELECT scope,number,title,url,branch,draft,merged,conflict,ci,updated_at,merged_at FROM repo_prs ORDER BY scope, number DESC`); err != nil {
		return nil, err
	}
	cs, err := s.db.QueryContext(ctx, `SELECT scope,number,file,old,new,context FROM repo_pr_changes ORDER BY rowid`)
	if err != nil {
		return nil, err
	}
	defer cs.Close()
	for cs.Next() {
		var scope string
		var n int
		var c PRChange
		if err := cs.Scan(&scope, &n, &c.File, &c.Old, &c.New, &c.Context); err != nil {
			return nil, err
		}
		if i, ok := idx[prKey(scope, n)]; ok {
			out[i].Changes = append(out[i].Changes, c)
		}
	}
	return out, cs.Err()
}

func prKey(scope string, n int) string { return scope + "#" + strconv.Itoa(n) }

// RepoPRUpdated : la date de dernière mise à jour connue de chaque PR du dépôt, pour ne
// relire les fichiers que des PR qui ont bougé.
func (s *Store) RepoPRUpdated(ctx context.Context, scope string) (map[int]time.Time, error) {
	rs, err := s.db.QueryContext(ctx, `SELECT number, updated_at FROM repo_prs WHERE scope=?`, scope)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := map[int]time.Time{}
	for rs.Next() {
		var n int
		var u string
		if err := rs.Scan(&n, &u); err != nil {
			return nil, err
		}
		out[n] = parseTS(u)
	}
	return out, rs.Err()
}

// PurgeRepoPRs supprime les PR des dépôts qui ne sont plus surveillés.
func (s *Store) PurgeRepoPRs(ctx context.Context, keepScopes []string) error {
	return s.purgeScopes(ctx, keepScopes, "repo_prs", "repo_pr_changes")
}

// PurgeBumps supprime les mises à jour des dépôts qui ne sont plus surveillés (« conteneurs » reste).
func (s *Store) PurgeBumps(ctx context.Context, keepScopes []string) error {
	return s.purgeScopes(ctx, append(keepScopes, "conteneurs"), "bumps")
}

func (s *Store) purgeScopes(ctx context.Context, keep []string, tables ...string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		marks := strings.TrimSuffix(strings.Repeat("?,", len(keep)), ",")
		args := make([]any, len(keep))
		for i, k := range keep {
			args[i] = k
		}
		for _, t := range tables {
			q := `DELETE FROM ` + t //nolint:gosec // G202 : t parcourt une liste de tables en dur
			if len(keep) > 0 {
				q += ` WHERE scope NOT IN (` + marks + `)`
			}
			if _, err := tx.ExecContext(ctx, q, args...); err != nil {
				return err
			}
		}
		return nil
	})
}
