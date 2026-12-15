package store

import (
	"context"
	"database/sql"
	"errors"
)

const metaSchema = `
CREATE TABLE IF NOT EXISTS meta (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
`

// Clés de meta pour la mise à jour.
const (
	MetaUpdateLatest    = "update_latest"     // dernière version publiée
	MetaUpdateCheckedAt = "update_checked_at" // dernière vérification
	MetaUpdateState     = "update_state"      // running, ok, error
	MetaUpdateMessage   = "update_message"
	MetaUpdateRequest   = "update_request" // demande du dashboard, consommée par le collecteur
)

// Meta renvoie une valeur ("" si absente).
func (s *Store) Meta(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SetMeta enregistre une valeur.
func (s *Store) SetMeta(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// TakeMeta lit puis supprime une valeur, d'un seul bloc.
func (s *Store) TakeMeta(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `DELETE FROM meta WHERE key=? RETURNING value`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}
