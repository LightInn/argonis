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
	MetaUpdateLatest     = "update_latest"     // dernière version publiée
	MetaUpdateCheckedAt  = "update_checked_at" // dernière vérification
	MetaUpdateState      = "update_state"      // running, ok, error
	MetaUpdateMessage    = "update_message"
	MetaUpdateSince      = "update_since"         // début de la mise à jour en cours (RFC3339)
	MetaUpdateRequest    = "update_request"       // demande du dashboard, consommée par le collecteur
	MetaUpdateCheckReq   = "update_check_request" // demande de vérification immédiate, consommée par le collecteur
	MetaUpdateChangelog  = "update_changelog"     // JSON : dernières releases et leurs notes
	MetaUpdateAuto       = "update_auto_tag"      // dernière version déjà tentée en installation automatique
	MetaNotifyTest       = "notify_test_request"  // demande d'un message de test, consommée par le collecteur
	MetaRestartRequest   = "restart_request"      // demande de redémarrage des services, consommée par le collecteur
	MetaNotifyTestRes    = "notify_test_result"   // résultat du dernier test
	MetaIntrusionRequest = "intrusion_request"    // demande d'un contrôle d'intrusion immédiat, consommée par le collecteur
	MetaIntrusionLast    = "intrusion_last_run"   // début du dernier contrôle d'intrusion (RFC 3339)
	MetaIntrusionVersion = "intrusion_version"    // version d'Argonis du dernier contrôle d'intrusion complet
	MetaReportRequest    = "report_request"       // demande d'envoi du rapport de la semaine, consommée par le collecteur
	MetaReportLast       = "report_last"          // préfixe : « report_last:<destination> », dernier rapport reçu à son heure (RFC 3339)
	MetaReportResult     = "report_result"        // résultat du dernier envoi : « date|message »
	MetaCollectorAlive   = "collector_alive"      // signe de vie du collecteur : « version|date RFC 3339 » (argonis status)
	MetaClearAccepted    = "clear_http_accepted"  // un administrateur accepte le dashboard en clair : date RFC 3339 (l'aperçu ne le dit plus)
	MetaSourcesKey       = "sources_key"          // sources lues ou présentes à la dernière vérification du collecteur : un changement lance une analyse
	MetaMatchVersion     = "match_version"        // version d'Argonis du dernier rapprochement qui a relu toutes les fiches (Match)
	MetaWebListen        = "web_listen"           // adresse d'écoute du dashboard en marche, publiée à son démarrage (argonis passkey add : le tunnel SSH)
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
	_, err := s.exec(ctx, `INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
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
