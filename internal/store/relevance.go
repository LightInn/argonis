package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"

	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/relevance"
)

func encodeFeatures(f relevance.Features) (av, imports, minor string) {
	if len(f.Imports) > 0 {
		b, _ := json.Marshal(f.Imports) // []string : aucune erreur possible
		imports = string(b)
	}
	return f.AV, imports, strings.Join(f.Minor, ",")
}

func decodeFeatures(av, imports, minor string) relevance.Features {
	f := relevance.Features{AV: av}
	if imports != "" {
		_ = json.Unmarshal([]byte(imports), &f.Imports)
	}
	if minor != "" {
		f.Minor = strings.Split(minor, ",")
	}
	return f
}

// backfillVulnFeatures extrait les attributs de pertinence des fiches enregistrées
// avant leur introduction (ou avec une version plus ancienne de l'extraction), et donne
// un résumé tiré des détails à celles qui n'en ont pas.
func backfillVulnFeatures(ctx context.Context, db *sql.DB) error {
	todo, err := staleFeatures(ctx, db)
	if err != nil || len(todo) == 0 {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, r := range todo {
		if _, err := tx.ExecContext(ctx, `UPDATE vulns SET av=?, imports=?, minor=?, summary=?, feat_v=?, derived='' WHERE id=?`, r.av, r.imports, r.minor, r.summary, relevance.FeaturesVersion, r.id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RefreshVulnTexts classe le texte des fiches qui ne l'ont pas encore été avec les règles
// actuelles (derived.go) : une fois après une mise à jour qui les change, par le collecteur.
// Par paquets de quelques centaines, lus, classés hors transaction puis écrits par lots courts.
func (s *Store) RefreshVulnTexts(ctx context.Context) (int, error) {
	const chunk = 500
	prefix := textVersion + "|"
	done := 0
	for {
		type row struct{ id, text string }
		var todo []row
		err := s.each(ctx, `SELECT id, summary, substr(details, 1, ?) FROM vulns WHERE substr(derived, 1, ?) <> ? LIMIT ?`, func(r *sql.Rows) error {
			var id, summary, details string
			if err := r.Scan(&id, &summary, &details); err != nil {
				return err
			}
			todo = append(todo, row{id, classifyText(id, osv.ShortSummary(summary, details), details).encode()})
			return nil
		}, textMax, len(prefix), prefix, chunk)
		if err != nil || len(todo) == 0 {
			return done, err
		}
		if err := s.batched(ctx, len(todo), func(tx *sql.Tx, i int) error {
			_, err := tx.ExecContext(ctx, `UPDATE vulns SET derived = ? WHERE id = ?`, todo[i].text, todo[i].id)
			return err
		}); err != nil {
			return done, err
		}
		done += len(todo)
	}
}

// featureRow : attributs recalculés d'une fiche.
type featureRow struct{ id, av, imports, minor, summary string }

// staleFeatures recalcule les attributs des fiches extraites par une version antérieure.
func staleFeatures(ctx context.Context, db *sql.DB) ([]featureRow, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, raw, summary, details FROM vulns WHERE feat_v < ?`, relevance.FeaturesVersion)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var todo []featureRow
	for rows.Next() {
		var id, raw, summary, details string
		if err := rows.Scan(&id, &raw, &summary, &details); err != nil {
			return nil, err
		}
		av, imp, minor := encodeFeatures(relevance.ParseFeatures(raw))
		todo = append(todo, featureRow{id, av, imp, minor, osv.ShortSummary(summary, details)})
	}
	return todo, rows.Err()
}
