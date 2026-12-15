package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// Origine d'une cible : ce que vous développez, ou ce que vous utilisez tel quel.
//
// Pour une cible « own », les dépendances sont les vôtres : chaque faille pertinente
// est une action possible. Pour une cible « used » (image d'un éditeur), vous ne
// corrigerez pas les sous-dépendances à la main : vous attendez la prochaine version
// de l'éditeur. Ses failles restent visibles mais rangées avec leur raison, sauf
// celles exploitées en vrai (KEV) ou très probablement exploitables (EPSS élevé).
const (
	OriginOwn  = "own"
	OriginUsed = "used"
)

// AutoOrigin devine l'origine d'une cible : l'hôte, les conteneurs construits depuis
// un dépôt git (Coolify) et ceux que vous avez désignés (own) sont à vous, tout le reste est utilisé tel quel.
func AutoOrigin(kind, coolifyGit string, own bool) string {
	if kind == "host" || own || strings.TrimSpace(coolifyGit) != "" {
		return OriginOwn
	}
	return OriginUsed
}

// OriginLabel donne le libellé d'une origine.
func OriginLabel(o string) string {
	if o == OriginOwn {
		return "développé par vous"
	}
	return "utilisé tel quel"
}

// SetOrigin fixe l'origine d'une cible. Vide ou « auto » rend la main à la détection.
func (s *Store) SetOrigin(ctx context.Context, targetID, origin string) error {
	defer s.InvalidateReadCache()
	if origin == "auto" {
		origin = ""
	}
	switch origin {
	case "", OriginOwn, OriginUsed:
	default:
		return fmt.Errorf("%w : origine %q", ErrInvalid, origin)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE targets SET id=id WHERE id=?`, targetID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO target_settings(target_id, origin) VALUES (?, ?)
		ON CONFLICT(target_id) DO UPDATE SET origin=excluded.origin`, targetID, origin)
	return err
}

// OriginOverride renvoie l'origine fixée à la main ("" : détection automatique).
func (s *Store) OriginOverride(ctx context.Context, targetID string) (string, error) {
	var o string
	err := s.db.QueryRowContext(ctx, `SELECT origin FROM target_settings WHERE target_id=?`, targetID).Scan(&o)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return o, err
}

// originOf applique l'origine fixée à la main, sinon la détection.
func originOf(override, kind, coolifyGit string, own bool) string {
	if override == OriginOwn || override == OriginUsed {
		return override
	}
	return AutoOrigin(kind, coolifyGit, own)
}

func (s *Store) originOverrides(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT target_id, origin FROM target_settings WHERE origin <> ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, o string
		if err := rows.Scan(&id, &o); err != nil {
			return nil, err
		}
		out[id] = o
	}
	return out, rows.Err()
}
