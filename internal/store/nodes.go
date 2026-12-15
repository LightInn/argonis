package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"
)

// Rôles d'une machine.
const (
	RolePrimary   = "primary"
	RoleSecondary = "secondary"
)

// Node est une machine surveillée : le principal lui-même ou un secondaire enregistré.
type Node struct {
	Name         string
	Role         string
	PublicKey    string // clé Ed25519 du secondaire, en base64
	RegisteredAt time.Time
	LastSeen     time.Time
	LastError    string
	Version      string
	Interval     time.Duration // fréquence d'envoi annoncée
	Revoked      bool
	Targets      int
}

// Silent indique qu'une machine n'a rien envoyé depuis plus de trois intervalles
// (et au moins 15 minutes).
func (n Node) Silent(now time.Time) bool {
	if n.Revoked {
		return false
	}
	limit := max(3*n.Interval, 15*time.Minute)
	return n.LastSeen.IsZero() || now.Sub(n.LastSeen) > limit
}

// Erreurs d'enregistrement.
var (
	ErrBadToken  = errors.New("jeton d'enregistrement invalide ou expiré")
	ErrNameTaken = errors.New("une autre machine porte déjà ce nom")
)

// CreateJoinToken crée un jeton d'enregistrement valable ttl et renvoie son secret.
// Seule son empreinte est conservée.
func (s *Store) CreateJoinToken(ctx context.Context, ttl time.Duration) (string, time.Time, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", time.Time{}, err
	}
	secret := base64.RawURLEncoding.EncodeToString(b)
	exp := time.Now().UTC().Add(ttl)
	_, err := s.db.ExecContext(ctx, `INSERT INTO join_tokens(hash, created_at, expires_at) VALUES (?, ?, ?)`,
		tokenHash(secret), now(), exp.Format(time.RFC3339))
	return secret, exp, err
}

func tokenHash(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}

// JoinNode enregistre un secondaire si le jeton est valide. Le jeton reste utilisable
// jusqu'à son expiration, pour enregistrer plusieurs machines d'un coup. Une machine
// déjà enregistrée avec la même clé peut se réenregistrer ; une machine révoquée
// peut revenir avec un nouveau jeton.
func (s *Store) JoinNode(ctx context.Context, secret, name, publicKey, version string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM join_tokens WHERE expires_at < ?`, now()); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM join_tokens WHERE hash=?`, tokenHash(secret)).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrBadToken
		}
		var role, key string
		var revoked bool
		err := tx.QueryRowContext(ctx, `SELECT role, public_key, revoked FROM nodes WHERE name=?`, name).Scan(&role, &key, &revoked)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return err
		case role == RolePrimary || (!revoked && key != publicKey):
			return ErrNameTaken
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO nodes(name, role, public_key, registered_at, version) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(name) DO UPDATE SET public_key=excluded.public_key, registered_at=excluded.registered_at,
				version=excluded.version, revoked=0, last_error=''`,
			name, RoleSecondary, publicKey, now(), version)
		return err
	})
}

// NodeKey renvoie la clé publique d'un secondaire actif.
func (s *Store) NodeKey(ctx context.Context, name string) (string, bool, error) {
	var key string
	err := s.db.QueryRowContext(ctx, `SELECT public_key FROM nodes WHERE name=? AND role=? AND revoked=0`, name, RoleSecondary).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return key, err == nil, err
}

// TouchNode note un envoi (réussi si errMsg est vide) et crée au besoin la ligne du principal.
func (s *Store) TouchNode(ctx context.Context, name, role, version string, interval time.Duration, errMsg string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO nodes(name, role, registered_at, last_seen, last_error, version, interval_s)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET last_seen=excluded.last_seen, last_error=excluded.last_error,
			version=excluded.version, interval_s=excluded.interval_s`,
		name, role, now(), now(), errMsg, version, int64(interval/time.Second))
	return err
}

// RevokeNode révoque un secondaire : ses envois sont refusés et ses cibles retirées.
func (s *Store) RevokeNode(ctx context.Context, name string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE nodes SET revoked=1 WHERE name=? AND role=?`, name, RoleSecondary)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM targets WHERE node=?`, name)
		return err
	})
}

// Nodes liste les machines, le principal d'abord.
func (s *Store) Nodes(ctx context.Context) ([]Node, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT n.name, n.role, n.public_key, n.registered_at, n.last_seen, n.last_error, n.version, n.interval_s, n.revoked,
	(SELECT COUNT(*) FROM targets t WHERE t.node = n.name AND t.present = 1)
FROM nodes n ORDER BY n.role = 'secondary', n.revoked, n.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Node
	for rows.Next() {
		var n Node
		var reg, seen string
		var interval int64
		if err := rows.Scan(&n.Name, &n.Role, &n.PublicKey, &reg, &seen, &n.LastError, &n.Version, &interval, &n.Revoked, &n.Targets); err != nil {
			return nil, err
		}
		n.RegisteredAt, n.LastSeen = ParseTime(reg), ParseTime(seen)
		n.Interval = time.Duration(interval) * time.Second
		out = append(out, n)
	}
	return out, rows.Err()
}

// CoolifyResource est une ressource Coolify mémorisée par le collecteur, pour que
// les inventaires des secondaires puissent y être rattachés sans le jeton Coolify.
type CoolifyResource struct {
	ID                                    int
	UUID, Name, Kind, Project, FQDN       string
	Status, GitRepository, GitBranch, Git string
}

// SaveCoolifyResources remplace la liste des ressources Coolify.
func (s *Store) SaveCoolifyResources(ctx context.Context, rs []CoolifyResource) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM coolify_resources`); err != nil {
			return err
		}
		for _, r := range rs {
			if r.UUID == "" {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO coolify_resources(uuid, id, name, kind, project, fqdn, status,
				git_repository, git_branch, git_commit) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				r.UUID, r.ID, r.Name, r.Kind, r.Project, r.FQDN, r.Status, r.GitRepository, r.GitBranch, r.Git); err != nil {
				return err
			}
		}
		return nil
	})
}

// CoolifyResources lit la liste mémorisée.
func (s *Store) CoolifyResources(ctx context.Context) ([]CoolifyResource, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, uuid, name, kind, project, fqdn, status, git_repository, git_branch, git_commit FROM coolify_resources`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CoolifyResource
	for rows.Next() {
		var r CoolifyResource
		if err := rows.Scan(&r.ID, &r.UUID, &r.Name, &r.Kind, &r.Project, &r.FQDN, &r.Status, &r.GitRepository, &r.GitBranch, &r.Git); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
