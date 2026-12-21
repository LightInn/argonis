package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Connexion au dashboard : passkeys (WebAuthn), codes d'enregistrement à usage unique émis
// en ligne de commande, et sessions du navigateur. Les jetons et les codes ne sont gardés
// que sous forme d'empreinte.
const passkeysSchema = `
CREATE TABLE IF NOT EXISTS passkeys (
	id TEXT PRIMARY KEY,
	cred_id TEXT NOT NULL UNIQUE,
	name TEXT NOT NULL,
	rp_id TEXT NOT NULL,
	credential TEXT NOT NULL,
	created_at TEXT NOT NULL,
	last_used TEXT NOT NULL DEFAULT '',
	role TEXT NOT NULL DEFAULT 'admin'
);
CREATE TABLE IF NOT EXISTS passkey_codes (
	hash TEXT PRIMARY KEY,
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	role TEXT NOT NULL DEFAULT 'admin'
);
CREATE TABLE IF NOT EXISTS web_sessions (
	hash TEXT PRIMARY KEY,
	method TEXT NOT NULL,
	passkey_id TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	last_seen TEXT NOT NULL,
	remote_addr TEXT NOT NULL DEFAULT ''
);
`

// Niveaux d'accès d'une passkey. Une passkey de lecture montre l'état du parc à un collègue :
// pas de réglages, pas de suivi, aucune écriture.
const (
	RoleAdmin  = "admin"
	RoleReader = "lecture"
)

// Façons d'ouvrir une session du dashboard.
const (
	SessionPasskey  = "passkey"
	SessionPassword = "password"
)

// Durées de la connexion au dashboard.
const (
	PasskeyCodeTTL    = 15 * time.Minute
	WebSessionIdle    = 7 * 24 * time.Hour  // sans visite, la session expire
	WebSessionMax     = 30 * 24 * time.Hour // durée de vie maximale, visites ou non
	webSessionRefresh = 10 * time.Minute    // la date de dernière visite n'est pas réécrite plus souvent
	maxPasskeys       = 20
)

// Erreurs de la connexion au dashboard.
var (
	ErrBadPasskeyCode  = errors.New("code d'enregistrement invalide, expiré ou déjà utilisé")
	ErrTooManyPasskeys = errors.New("trop de passkeys enregistrées : révoquez-en une d'abord")
	ErrPasskeyExists   = errors.New("cette passkey est déjà enregistrée")
)

// Passkey est une clé d'accès enregistrée pour le dashboard.
type Passkey struct {
	ID         string // identifiant court, pour l'interface et la ligne de commande
	CredID     string // identifiant WebAuthn de la clé, en base64url
	Name       string
	RPID       string // domaine pour lequel la clé est valable
	Credential []byte // enregistrement WebAuthn (JSON), opaque pour le store
	CreatedAt  time.Time
	LastUsed   time.Time
	Role       string // RoleAdmin ou RoleReader
	// Folder : une passkey de lecture limitée à un dossier ne voit que ses cibles ("" : tout le
	// parc ; store.NoFolder : les cibles sans dossier).
	Folder string
}

// Reader dit si la passkey ne donne qu'un accès en lecture.
func (p Passkey) Reader() bool { return p.Role == RoleReader }

// WebSession est une session ouverte du dashboard.
type WebSession struct {
	ID        string // identifiant public (début de l'empreinte du jeton), pour la liste et la fermeture
	Method    string // SessionPasskey ou SessionPassword
	PasskeyID string
	Role      string // RoleAdmin, ou RoleReader pour une session ouverte par passkey de lecture
	Folder    string // le dossier d'une passkey de lecture limitée ("" : tout le parc)
	CreatedAt time.Time
	ExpiresAt time.Time
}

// codeAlphabet : sans 0, O, 1, I ni L, pour un code lu à l'écran et retapé.
const codeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

// normalizeCode retire les tirets et les espaces d'un code retapé et le met en majuscules.
func normalizeCode(code string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
}

// CreatePasskeyCode crée un code à usage unique (XXXX-XXXX-XXXX-XXXX, 79 bits) qui autorise
// l'enregistrement d'une passkey d'administration. Seule son empreinte est conservée.
func (s *Store) CreatePasskeyCode(ctx context.Context, ttl time.Duration) (string, time.Time, error) {
	return s.CreatePasskeyCodeFor(ctx, ttl, RoleAdmin)
}

// CreatePasskeyCodeFor crée un code pour une passkey du niveau role (RoleAdmin, RoleReader).
func (s *Store) CreatePasskeyCodeFor(ctx context.Context, ttl time.Duration, role string) (string, time.Time, error) {
	return s.CreatePasskeyCodeScoped(ctx, ttl, role, "")
}

// ErrScopeNeedsReader : seul un accès en lecture se limite à un dossier.
var ErrScopeNeedsReader = errors.New("seul un accès en lecture se limite à un dossier")

// CheckAccessFolder vérifie le dossier d'un accès limité ("" : tout le parc).
func CheckAccessFolder(folder string) error {
	if len(folder) > maxFolderLen || strings.ContainsAny(folder, "\n\r\x00") || folder != strings.TrimSpace(folder) {
		return errors.New("nom de dossier invalide")
	}
	return nil
}

// checkAccessScope : un niveau d'accès connu, et un dossier seulement en lecture.
func checkAccessScope(role, folder string) error {
	switch {
	case role != RoleAdmin && role != RoleReader:
		return errors.New("niveau d'accès inconnu : " + role)
	case folder != "" && role != RoleReader:
		return ErrScopeNeedsReader
	}
	return CheckAccessFolder(folder)
}

// CreatePasskeyCodeScoped crée un code pour une passkey du niveau role, limitée au dossier folder
// ("" : tout le parc ; un dossier n'est permis qu'en lecture).
func (s *Store) CreatePasskeyCodeScoped(ctx context.Context, ttl time.Duration, role, folder string) (string, time.Time, error) {
	if err := checkAccessScope(role, folder); err != nil {
		return "", time.Time{}, err
	}
	raw := make([]byte, 16)
	var b strings.Builder
	for b.Len() < len(raw) {
		if _, err := rand.Read(raw); err != nil {
			return "", time.Time{}, err
		}
		for _, c := range raw {
			// Tirage sans biais : 248 est le plus grand multiple de 31 sous 256.
			if c < 248 && b.Len() < len(raw) {
				b.WriteByte(codeAlphabet[int(c)%len(codeAlphabet)])
			}
		}
	}
	code := b.String()
	exp := time.Now().UTC().Add(ttl)
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM passkey_codes WHERE expires_at < ?`, now()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO passkey_codes(hash, created_at, expires_at, role, folder) VALUES (?, ?, ?, ?, ?)`,
			hashOf(code), now(), ts(exp), role, folder)
		return err
	})
	return code[:4] + "-" + code[4:8] + "-" + code[8:12] + "-" + code[12:], exp, err
}

// PasskeyCodeValid dit si le code existe et n'a pas expiré, sans le consommer.
func (s *Store) PasskeyCodeValid(ctx context.Context, code string) (bool, error) {
	_, ok, err := s.PasskeyCodeRole(ctx, code)
	return ok, err
}

// PasskeyCodeRole renvoie le niveau d'accès que donnera le code, s'il vaut encore.
func (s *Store) PasskeyCodeRole(ctx context.Context, code string) (string, bool, error) {
	role, _, ok, err := s.PasskeyCodeScope(ctx, code)
	return role, ok, err
}

// PasskeyCodeScope renvoie le niveau d'accès et le dossier que donnera le code, s'il vaut encore.
func (s *Store) PasskeyCodeScope(ctx context.Context, code string) (role, folder string, ok bool, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT role, folder FROM passkey_codes WHERE hash=? AND expires_at >= ?`,
		hashOf(normalizeCode(code)), now()).Scan(&role, &folder)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	return role, folder, err == nil, err
}

// AddPasskey enregistre une passkey. Un code non vide est consommé dans la même transaction
// (ErrBadPasskeyCode s'il ne vaut plus rien) et donne son niveau d'accès à la passkey ; un code
// vide veut dire que l'appelant a déjà vérifié le droit d'en ajouter une (session ouverte par
// passkey d'administration), et p.Role est gardé (administration s'il est vide).
func (s *Store) AddPasskey(ctx context.Context, p Passkey, code string) (Passkey, error) {
	id, err := randomToken(6)
	if err != nil {
		return p, err
	}
	p.ID, p.CreatedAt = id, time.Now().UTC()
	if p.Role == "" {
		p.Role = RoleAdmin
	}
	err = s.tx(ctx, func(tx *sql.Tx) error {
		if code != "" {
			role, folder, err := takeCode(ctx, tx, code)
			if err != nil {
				return err
			}
			p.Role, p.Folder = role, folder
		}
		if err := checkAccessScope(p.Role, p.Folder); err != nil {
			return err
		}
		var count, same int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(cred_id=?), 0) FROM passkeys`, p.CredID).Scan(&count, &same); err != nil {
			return err
		}
		if same > 0 {
			return ErrPasskeyExists
		}
		if count >= maxPasskeys {
			return ErrTooManyPasskeys
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO passkeys(id, cred_id, name, rp_id, credential, created_at, role, folder) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			p.ID, p.CredID, p.Name, p.RPID, string(p.Credential), ts(p.CreatedAt), p.Role, p.Folder)
		return err
	})
	return p, err
}

// takeCode consomme un code d'enregistrement et renvoie le niveau d'accès et le dossier qu'il
// donne (ErrBadPasskeyCode s'il ne vaut plus rien).
func takeCode(ctx context.Context, tx *sql.Tx, code string) (role, folder string, err error) {
	err = tx.QueryRowContext(ctx, `DELETE FROM passkey_codes WHERE hash=? AND expires_at >= ? RETURNING role, folder`, hashOf(normalizeCode(code)), now()).Scan(&role, &folder)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrBadPasskeyCode
	}
	return role, folder, err
}

// Passkeys liste les passkeys, la plus ancienne d'abord.
func (s *Store) Passkeys(ctx context.Context) ([]Passkey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, cred_id, name, rp_id, credential, created_at, last_used, role, folder FROM passkeys ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Passkey
	for rows.Next() {
		var p Passkey
		var cred, created, used string
		if err := rows.Scan(&p.ID, &p.CredID, &p.Name, &p.RPID, &cred, &created, &used, &p.Role, &p.Folder); err != nil {
			return nil, err
		}
		p.Credential = []byte(cred)
		p.CreatedAt, _ = time.Parse(time.RFC3339, created)
		p.LastUsed, _ = time.Parse(time.RFC3339, used)
		out = append(out, p)
	}
	return out, rows.Err()
}

// HasPasskeys dit si au moins une passkey est enregistrée.
func (s *Store) HasPasskeys(ctx context.Context) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM passkeys)`).Scan(&n)
	return n > 0, err
}

// TouchPasskey note une connexion réussie : date, et enregistrement WebAuthn mis à jour
// (compteur de signatures).
func (s *Store) TouchPasskey(ctx context.Context, id string, credential []byte) error {
	_, err := s.exec(ctx, `UPDATE passkeys SET last_used=?, credential=? WHERE id=?`, now(), string(credential), id)
	return err
}

// DeletePasskey révoque une passkey et ferme les sessions qu'elle a ouvertes.
func (s *Store) DeletePasskey(ctx context.Context, id string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM passkeys WHERE id=?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM web_sessions WHERE passkey_id=?`, id)
		return err
	})
}

// CreateWebSession ouvre une session du dashboard et renvoie son jeton, dont seule
// l'empreinte est conservée.
func (s *Store) CreateWebSession(ctx context.Context, method, passkeyID, remote string) (string, time.Time, error) {
	token, err := randomToken(32)
	if err != nil {
		return "", time.Time{}, err
	}
	exp := time.Now().UTC().Add(WebSessionIdle)
	err = s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM web_sessions WHERE expires_at < ?`, now()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO web_sessions(hash, method, passkey_id, created_at, expires_at, last_seen, remote_addr)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, hashOf(token), method, passkeyID, now(), ts(exp), now(), remote)
		return err
	})
	return token, exp, err
}

// WebSessionOf vérifie un jeton de session (ErrBadSession s'il est inconnu ou expiré) et
// repousse son expiration : une session utilisée reste ouverte, dans la limite de WebSessionMax.
// Le rôle vient de la passkey : une session de passkey dont la passkey n'existe plus est
// refusée, jamais promue ; seule une session par mot de passe est d'administration d'office.
func (s *Store) WebSessionOf(ctx context.Context, token string) (WebSession, error) {
	var ws WebSession
	var created, expires, seen string
	var role, folder sql.NullString
	hash := hashOf(token)
	err := s.db.QueryRowContext(ctx, `SELECT w.method, w.passkey_id, w.created_at, w.expires_at, w.last_seen, p.role, p.folder
		FROM web_sessions w LEFT JOIN passkeys p ON p.id = w.passkey_id AND w.passkey_id <> '' WHERE w.hash=?`, hash).
		Scan(&ws.Method, &ws.PasskeyID, &created, &expires, &seen, &role, &folder)
	if errors.Is(err, sql.ErrNoRows) {
		return ws, ErrBadSession
	}
	if err != nil {
		return ws, err
	}
	switch {
	case role.Valid:
		ws.Role, ws.Folder = role.String, folder.String
	case ws.Method == SessionPassword:
		ws.Role = RoleAdmin
	default:
		return ws, ErrBadSession // passkey disparue, ou méthode inconnue
	}
	ws.ID = hash[:sessionIDLen]
	ws.CreatedAt, _ = time.Parse(time.RFC3339, created)
	ws.ExpiresAt, _ = time.Parse(time.RFC3339, expires)
	last, _ := time.Parse(time.RFC3339, seen)
	t := time.Now().UTC()
	if !t.Before(ws.ExpiresAt) {
		return ws, ErrBadSession
	}
	if t.Sub(last) >= webSessionRefresh {
		ws.ExpiresAt = t.Add(WebSessionIdle)
		if limit := ws.CreatedAt.Add(WebSessionMax); ws.ExpiresAt.After(limit) {
			ws.ExpiresAt = limit
		}
		if _, err := s.exec(ctx, `UPDATE web_sessions SET last_seen=?, expires_at=? WHERE hash=?`, ts(t), ts(ws.ExpiresAt), hash); err != nil {
			return ws, err
		}
	}
	return ws, nil
}

// sessionIDLen : longueur de l'identifiant public d'une session, pris au début de l'empreinte
// du jeton (64 bits : sans rapport avec le jeton lui-même, qui ne s'en déduit pas).
const sessionIDLen = 16

// WebSessionInfo décrit une session ouverte, pour la liste des sessions.
type WebSessionInfo struct {
	ID          string
	Method      string
	PasskeyID   string
	PasskeyName string // "" : session par mot de passe, ou passkey révoquée depuis
	Role        string // RoleAdmin ou RoleReader
	Folder      string // le dossier d'une passkey de lecture limitée ("" : tout le parc)
	CreatedAt   time.Time
	LastSeen    time.Time
	ExpiresAt   time.Time
	RemoteAddr  string
}

// WebSessions liste les sessions ouvertes, la plus récemment utilisée d'abord.
func (s *Store) WebSessions(ctx context.Context) ([]WebSessionInfo, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT substr(w.hash, 1, ?), w.method, w.passkey_id, COALESCE(p.name, ''), CASE WHEN w.method = ? THEN 'admin' ELSE COALESCE(p.role, '') END, COALESCE(p.folder, ''), w.created_at, w.last_seen, w.expires_at, w.remote_addr
		FROM web_sessions w LEFT JOIN passkeys p ON p.id = w.passkey_id
		WHERE w.expires_at >= ? ORDER BY w.last_seen DESC`, sessionIDLen, SessionPassword, now())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []WebSessionInfo
	for rows.Next() {
		var w WebSessionInfo
		var created, seen, expires string
		if err := rows.Scan(&w.ID, &w.Method, &w.PasskeyID, &w.PasskeyName, &w.Role, &w.Folder, &created, &seen, &expires, &w.RemoteAddr); err != nil {
			return nil, err
		}
		w.CreatedAt, _ = time.Parse(time.RFC3339, created)
		w.LastSeen, _ = time.Parse(time.RFC3339, seen)
		w.ExpiresAt, _ = time.Parse(time.RFC3339, expires)
		out = append(out, w)
	}
	return out, rows.Err()
}

// CloseWebSession ferme une session désignée par son identifiant public (sql.ErrNoRows : inconnue).
func (s *Store) CloseWebSession(ctx context.Context, id string) error {
	if len(id) != sessionIDLen {
		return sql.ErrNoRows
	}
	res, err := s.exec(ctx, `DELETE FROM web_sessions WHERE substr(hash, 1, ?) = ?`, sessionIDLen, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// CloseOtherWebSessions ferme toutes les sessions sauf keep (identifiant public ; "" : toutes)
// et renvoie leur nombre.
func (s *Store) CloseOtherWebSessions(ctx context.Context, keep string) (int, error) {
	res, err := s.exec(ctx, `DELETE FROM web_sessions WHERE substr(hash, 1, ?) <> ?`, sessionIDLen, keep)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// DeleteWebSession ferme une session (déconnexion).
func (s *Store) DeleteWebSession(ctx context.Context, token string) error {
	_, err := s.exec(ctx, `DELETE FROM web_sessions WHERE hash=?`, hashOf(token))
	return err
}

// ExpireWebSession avance l'expiration d'une session, pour les tests et les fermetures forcées.
func (s *Store) ExpireWebSession(ctx context.Context, token string, at time.Time) error {
	_, err := s.exec(ctx, `UPDATE web_sessions SET expires_at=? WHERE hash=?`, ts(at), hashOf(token))
	return err
}
