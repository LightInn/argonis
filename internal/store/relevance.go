package store

import (
	"database/sql"
	"encoding/json"
	"strings"

	"github.com/LightInn/argonis/internal/relevance"
)

func encodeFeatures(f relevance.Features) (av, imports string) {
	if len(f.Imports) > 0 {
		if b, err := json.Marshal(f.Imports); err == nil {
			imports = string(b)
		}
	}
	return f.AV, imports
}

func decodeFeatures(av, imports string) relevance.Features {
	f := relevance.Features{AV: av}
	if imports != "" {
		_ = json.Unmarshal([]byte(imports), &f.Imports)
	}
	return f
}

// backfillVulnFeatures extrait les attributs de pertinence des fiches enregistrées
// avant leur introduction (ou avec une version plus ancienne de l'extraction).
func backfillVulnFeatures(db *sql.DB) error {
	rows, err := db.Query(`SELECT id, raw FROM vulns WHERE feat_v < ?`, relevance.FeaturesVersion)
	if err != nil {
		return err
	}
	type row struct{ id, av, imports string }
	var todo []row
	for rows.Next() {
		var id, raw string
		if err := rows.Scan(&id, &raw); err != nil {
			rows.Close()
			return err
		}
		av, imp := encodeFeatures(relevance.ParseFeatures(raw))
		todo = append(todo, row{id, av, imp})
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(todo) == 0 {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, r := range todo {
		if _, err := tx.Exec(`UPDATE vulns SET av=?, imports=?, feat_v=? WHERE id=?`, r.av, r.imports, relevance.FeaturesVersion, r.id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func splitLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}
