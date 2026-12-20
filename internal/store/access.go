package store

import (
	"context"
	"database/sql"
	"time"
)

// Journal des accès au dashboard : connexions, échecs, passkeys ajoutées ou révoquées. Il
// n'est écrit qu'à ces moments-là, jamais à chaque requête ; les échecs répétés d'une adresse
// s'additionnent sur une ligne. Les événements à signaler (passkey ajoutée, connexion depuis
// une adresse jamais vue) attendent que le collecteur, qui détient les destinations d'alerte,
// les envoie.
const accessSchema = `
CREATE TABLE IF NOT EXISTS access_log (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	at TEXT NOT NULL,
	kind TEXT NOT NULL,
	method TEXT NOT NULL DEFAULT '',
	who TEXT NOT NULL DEFAULT '',
	role TEXT NOT NULL DEFAULT '',
	addr TEXT NOT NULL DEFAULT '',
	count INTEGER NOT NULL DEFAULT 1,
	alert TEXT NOT NULL DEFAULT '',
	alerted INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS access_log_alert ON access_log(alerted) WHERE alert <> '';
CREATE TABLE IF NOT EXISTS access_addresses (
	addr TEXT PRIMARY KEY,
	first_seen TEXT NOT NULL
);
`

// Événements du journal des accès.
const (
	AccessLogin         = "login"           // session ouverte
	AccessFailed        = "failed"          // mot de passe, code ou passkey refusés
	AccessPasskeyAdded  = "passkey_added"   // nouvelle passkey
	AccessPasskeyRevoke = "passkey_revoked" // passkey révoquée
)

// AccessGrouped : la façon d'une ligne d'échecs regroupés, quand ils arrivent trop vite pour
// être notés un à un (Addr dit alors combien d'adresses).
const AccessGrouped = "regroupes"

// Raisons de signaler un événement.
const (
	AlertNewPasskey = "new_passkey"
	AlertNewAddress = "new_address"
)

// Bornes du journal.
const (
	accessKeep      = 500              // lignes gardées
	accessMergeSpan = 10 * time.Minute // échecs d'une même adresse regroupés sur une ligne
)

// AccessEvent est une ligne du journal des accès.
type AccessEvent struct {
	ID     int64
	At     time.Time
	Kind   string // AccessLogin, AccessFailed…
	Method string // passkey, password, code
	Who    string // nom de la passkey, ou "" (mot de passe)
	Role   string // RoleAdmin ou RoleReader, pour une passkey
	Addr   string // adresse du client
	Count  int    // échecs regroupés (0 ou 1 : un seul)
	Alert  string // AlertNewPasskey, AlertNewAddress ou ""
}

// LogAccess ajoute un événement au journal. Un échec s'ajoute à la ligne d'échec de la même
// adresse s'il en existe une de moins de dix minutes. Une connexion depuis une adresse (son
// réseau, voir addrKey) jamais vue est à signaler, sauf la toute première. Une passkey ajoutée
// l'est toujours.
func (s *Store) LogAccess(ctx context.Context, e AccessEvent, addrKey string) error {
	e.At = time.Now().UTC()
	return s.tx(ctx, func(tx *sql.Tx) error {
		if e.Kind == AccessFailed {
			merged, err := mergeFailure(ctx, tx, e)
			if err != nil || merged {
				return err
			}
		}
		var err error
		if e.Alert, err = accessAlert(ctx, tx, e, addrKey); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO access_log(at, kind, method, who, role, addr, count, alert) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			ts(e.At), e.Kind, e.Method, e.Who, e.Role, e.Addr, max(e.Count, 1), e.Alert); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM access_log WHERE id <= (SELECT MAX(id) FROM access_log) - ?`, accessKeep)
		return err
	})
}

// mergeFailure ajoute un échec à la ligne d'échec récente de la même adresse, s'il y en a une.
func mergeFailure(ctx context.Context, tx *sql.Tx, e AccessEvent) (bool, error) {
	res, err := tx.ExecContext(ctx, `UPDATE access_log SET count = count + ?, at = ? WHERE id = (
		SELECT id FROM access_log WHERE kind = ? AND addr = ? AND method = ? AND at >= ? ORDER BY id DESC LIMIT 1)`,
		max(e.Count, 1), ts(e.At), AccessFailed, e.Addr, e.Method, ts(e.At.Add(-accessMergeSpan)))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// accessAlert : la raison de signaler l'événement ("" : aucune).
func accessAlert(ctx context.Context, tx *sql.Tx, e AccessEvent, addrKey string) (string, error) {
	switch {
	case e.Kind == AccessPasskeyAdded:
		return AlertNewPasskey, nil
	case e.Kind != AccessLogin || addrKey == "":
		return "", nil
	}
	fresh, first, err := newAddress(ctx, tx, addrKey, e.At)
	if err != nil || !fresh || first {
		return "", err
	}
	return AlertNewAddress, nil
}

// newAddress retient une adresse de connexion : fresh si elle n'avait jamais été vue, first si
// c'est la toute première (installation : rien à signaler).
func newAddress(ctx context.Context, tx *sql.Tx, key string, at time.Time) (fresh, first bool, err error) {
	var known, total int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(addr = ?), 0), COUNT(*) FROM access_addresses`, key).Scan(&known, &total); err != nil {
		return false, false, err
	}
	if known > 0 {
		return false, false, nil
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO access_addresses(addr, first_seen) VALUES (?, ?)`, key, ts(at))
	return true, total == 0, err
}

// AccessLog renvoie les n derniers événements, le plus récent d'abord.
func (s *Store) AccessLog(ctx context.Context, n int) ([]AccessEvent, error) {
	return s.accessEvents(ctx, `SELECT id, at, kind, method, who, role, addr, count, alert FROM access_log ORDER BY id DESC LIMIT ?`, n)
}

// UnalertedAccess renvoie les événements à signaler qui ne l'ont pas encore été.
func (s *Store) UnalertedAccess(ctx context.Context) ([]AccessEvent, error) {
	return s.accessEvents(ctx, `SELECT id, at, kind, method, who, role, addr, count, alert FROM access_log WHERE alert <> '' AND alerted = 0 ORDER BY id LIMIT ?`, 20)
}

// MarkAccessAlerted note des événements comme signalés.
func (s *Store) MarkAccessAlerted(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, `UPDATE access_log SET alerted = 1 WHERE id = ?`, id); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) accessEvents(ctx context.Context, q string, args ...any) ([]AccessEvent, error) {
	var out []AccessEvent
	err := s.each(ctx, q, func(r *sql.Rows) error {
		var e AccessEvent
		var at string
		if err := r.Scan(&e.ID, &at, &e.Kind, &e.Method, &e.Who, &e.Role, &e.Addr, &e.Count, &e.Alert); err != nil {
			return err
		}
		e.At, _ = time.Parse(time.RFC3339, at)
		out = append(out, e)
		return nil
	}, args...)
	return out, err
}

// accessVia : la façon de se présenter, dite en clair.
var accessVia = map[string]string{ //nolint:gosec // G101 : libellés, aucun secret
	"passkey":     "par passkey",
	"password":    "par mot de passe",
	"code":        "avec un code",
	"commande":    "en ligne de commande",
	AccessGrouped: "au-delà du débit, regroupés",
}

// What dit l'événement en quelques mots.
func (e AccessEvent) What() string {
	via := accessVia[e.Method]
	switch e.Kind {
	case AccessLogin:
		return "connexion " + via
	case AccessFailed:
		if e.Count > 1 {
			return "échecs " + via
		}
		return "échec " + via
	case AccessPasskeyAdded:
		return "passkey ajoutée " + via
	case AccessPasskeyRevoke:
		return "passkey révoquée " + via
	}
	return e.Kind
}
