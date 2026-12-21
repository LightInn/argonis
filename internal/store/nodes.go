package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/LightInn/argonis/internal/bump"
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
	// LastPoll : dernière fois que le secondaire est venu chercher ses tâches (zéro : jamais,
	// version ancienne ou pilotage coupé par ARGONIS_REMOTE_CONTROL=false).
	LastPoll time.Time
	// Task : la dernière tâche demandée à cette machine (nil : aucune).
	Task *NodeTask
	// FollowError : pourquoi le secondaire n'a pas pu suivre la version du principal, d'après
	// son dernier envoi ("" : pas d'échec, ou version qui ne le dit pas, avant v0.20.1).
	FollowError string
}

// Controllable dit si le secondaire se laisse piloter : il est venu chercher ses tâches
// il y a peu (il interroge le principal chaque minute).
func (n Node) Controllable(now time.Time) bool {
	return n.Role == RoleSecondary && !n.Revoked && !n.LastPoll.IsZero() && now.Sub(n.LastPoll) < 3*time.Minute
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

// batchedSince : première version dont le secondaire envoie son inventaire par lots, signale
// ses échecs au principal et vient chercher ses tâches.
const batchedSince = "v0.10.0"

// SilenceHint dit, pour un secondaire silencieux, ce que le principal sait de la cause et quoi
// faire sur la machine ("" : rien à ajouter, ou machine qui n'est pas silencieuse). La raison
// signalée par la machine elle-même (LastError) prime : elle est affichée à part.
func (n Node) SilenceHint(now time.Time) string {
	if n.Role != RoleSecondary || !n.Silent(now) || n.LastError != "" {
		return ""
	}
	old := false
	if v, ok := bump.ParseVersion(n.Version); ok {
		first, _ := bump.ParseVersion(batchedSince)
		old = bump.Compare(v, first) < 0
	}
	switch {
	case old:
		return "Cette machine tourne en " + n.Version + " : avant " + batchedSince + ", un secondaire analyse toutes ses images avant le premier envoi, " +
			"ne signale pas ses échecs et ne se met à jour qu'après un envoi réussi. La mettre à jour sur place (sudo argonis update), " +
			"puis lire journalctl -u argonis-secondary."
	case !n.LastPoll.IsZero() && now.Sub(n.LastPoll) < 3*time.Minute:
		if n.LastSeen.IsZero() {
			return "Le service tourne (il vient de contacter le principal) : le premier inventaire est en cours."
		}
		return "Le service tourne (il vient de contacter le principal) mais n'envoie plus d'inventaire : lire journalctl -u argonis-secondary sur la machine."
	case n.LastSeen.IsZero():
		return "Aucun contact depuis l'enregistrement : le service argonis-secondary ne tourne pas, ou n'atteint pas le port du principal. " +
			"Sur la machine : sudo argonis secondary status, puis journalctl -u argonis-secondary."
	}
	return "Plus aucun contact : machine éteinte, service arrêté ou réseau coupé. Sur la machine : sudo argonis secondary status."
}

// Erreurs d'enregistrement.
var (
	ErrBadToken  = errors.New("jeton d'enregistrement invalide ou expiré")
	ErrNameTaken = errors.New("une autre machine porte déjà ce nom")
	// ErrRevokedSince : la machine a été révoquée après la création du jeton. Un jeton reste
	// réutilisable une heure ; sans ce refus, un secondaire en pod qui redémarre dans l'heure
	// rejouerait son enregistrement et reviendrait sans que personne ne l'ait voulu.
	ErrRevokedSince = errors.New("machine révoquée après la création de ce jeton : un nouveau jeton la fera revenir")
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
	_, err := s.exec(ctx, `INSERT INTO join_tokens(hash, created_at, expires_at) VALUES (?, ?, ?)`,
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
// ne revient qu'avec un jeton créé après sa révocation.
func (s *Store) JoinNode(ctx context.Context, secret, name, publicKey, version string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM join_tokens WHERE expires_at < ?`, now()); err != nil {
			return err
		}
		var created string
		err := tx.QueryRowContext(ctx, `SELECT created_at FROM join_tokens WHERE hash=?`, tokenHash(secret)).Scan(&created)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return ErrBadToken
		case err != nil:
			return err
		}
		var role, key, revokedAt string
		var revoked bool
		err = tx.QueryRowContext(ctx, `SELECT role, public_key, revoked, revoked_at FROM nodes WHERE name=?`, name).Scan(&role, &key, &revoked, &revokedAt)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return err
		case role == RolePrimary || (!revoked && key != publicKey):
			return ErrNameTaken
		case revoked && created <= revokedAt:
			// Dates RFC 3339 en UTC, comparables en texte ; à la même seconde, le doute refuse.
			return ErrRevokedSince
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO nodes(name, role, public_key, registered_at, version) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(name) DO UPDATE SET public_key=excluded.public_key, registered_at=excluded.registered_at,
				version=excluded.version, revoked=0, revoked_at='', last_error=''`,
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
	return s.TouchNodeAt(ctx, name, role, version, interval, errMsg, InventoryVersion, "")
}

// TouchNodeAt : TouchNode, avec le format d'inventaire de la machine (report.InventoryVersion)
// et pourquoi elle n'a pas pu suivre la version du principal ("" : pas d'échec). Une seule
// écriture : un envoi où rien n'a changé n'en fait pas une de plus.
func (s *Store) TouchNodeAt(ctx context.Context, name, role, version string, interval time.Duration, errMsg string, inventory int, followErr string) error {
	if role == RoleSecondary {
		// Un secondaire n'existe que par son enregistrement (JoinNode) : un envoi encore en
		// cours pendant sa suppression ou sa révocation ne doit pas le faire revenir.
		res, err := s.exec(ctx, `UPDATE nodes SET last_seen=?, last_error=?, version=?, interval_s=?, inventory_v=?, follow_error=?
			WHERE name=? AND role=? AND revoked=0`, now(), errMsg, version, int64(interval/time.Second), inventory, followErr, name, RoleSecondary)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			// Supprimé ou révoqué pendant l'envoi : les cibles qu'il vient d'écrire partent aussi.
			_, err = s.exec(ctx, `DELETE FROM targets WHERE node=?`, name)
		}
		return err
	}
	_, err := s.exec(ctx, `INSERT INTO nodes(name, role, registered_at, last_seen, last_error, version, interval_s, inventory_v, follow_error)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET last_seen=excluded.last_seen, last_error=excluded.last_error,
			version=excluded.version, interval_s=excluded.interval_s, inventory_v=excluded.inventory_v, follow_error=excluded.follow_error`,
		name, role, now(), now(), errMsg, version, int64(interval/time.Second), inventory, followErr)
	return err
}

// NodeInventory : le format d'inventaire de la machine, d'après son dernier envoi (0 : inconnu,
// secondaire plus ancien que ce champ ou pas encore reçu).
func (s *Store) NodeInventory(ctx context.Context, name string) (int, error) {
	var inv int
	err := s.db.QueryRowContext(ctx, `SELECT inventory_v FROM nodes WHERE name=?`, name).Scan(&inv)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return inv, err
}

// NoteNodeError note la raison pour laquelle un secondaire n'a pas pu envoyer son
// inventaire, sans compter l'envoi comme reçu : la machine reste silencieuse, avec sa raison.
func (s *Store) NoteNodeError(ctx context.Context, name, version, msg string) error {
	if len(msg) > 2000 {
		msg = msg[:2000]
	}
	_, err := s.exec(ctx, `UPDATE nodes SET last_error=?, version=CASE WHEN ?='' THEN version ELSE ? END
		WHERE name=? AND revoked=0`, msg, version, version, name)
	return err
}

// RevokeNode révoque un secondaire : ses envois sont refusés et ses cibles retirées.
func (s *Store) RevokeNode(ctx context.Context, name string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE nodes SET revoked=1, revoked_at=? WHERE name=? AND role=?`, now(), name, RoleSecondary)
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

// RemoveNode supprime un secondaire et tout ce qui lui est propre : ses cibles, ses tâches
// et son alerte de silence. Sa clé disparaît avec lui, donc ses
// envois sont refusés ; il ne revient qu'avec un nouveau jeton d'enregistrement. Le principal
// ne se supprime pas.
func (s *Store) RemoveNode(ctx context.Context, name string) error {
	err := s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM nodes WHERE name=? AND role=?`, name, RoleSecondary)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
		return execEach(ctx, tx, []string{name},
			`DELETE FROM targets WHERE node = ?`, `DELETE FROM node_tasks WHERE node = ?`, `DELETE FROM node_alerts WHERE name = ?`,
			`DELETE FROM scan_sources WHERE reporter = ?`)
	})
	if err != nil {
		return err
	}
	return s.PruneSources(ctx)
}

// Nodes liste les machines, le principal d'abord ; rien pour un accès limité à un dossier
// (une machine porte aussi les cibles des autres : son compte de cibles, sa dernière erreur).
func (s *Store) Nodes(ctx context.Context, sc Scope) ([]Node, error) {
	if sc.Limited {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT n.name, n.role, n.public_key, n.registered_at, n.last_seen, n.last_error, n.version, n.interval_s, n.revoked,
	(SELECT COUNT(*) FROM targets t WHERE t.node = n.name AND t.present = 1), n.last_poll, n.follow_error
FROM nodes n ORDER BY n.role = 'secondary', n.revoked, n.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Node
	for rows.Next() {
		var n Node
		var reg, seen, poll string
		var interval int64
		if err := rows.Scan(&n.Name, &n.Role, &n.PublicKey, &reg, &seen, &n.LastError, &n.Version, &interval, &n.Revoked, &n.Targets, &poll, &n.FollowError); err != nil {
			return nil, err
		}
		n.RegisteredAt, n.LastSeen, n.LastPoll = ParseTime(reg), ParseTime(seen), ParseTime(poll)
		n.Interval = time.Duration(interval) * time.Second
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	last, err := s.lastNodeTasks(ctx)
	if err != nil {
		return nil, err
	}
	for i := range out {
		if t, ok := last[out[i].Name]; ok {
			out[i].Task = &t
		}
	}
	return out, nil
}

// CoolifyResource est une ressource Coolify mémorisée par le collecteur, pour que
// les inventaires des secondaires puissent y être rattachés sans le jeton Coolify.
type CoolifyResource struct {
	ID                                    int
	UUID, Name, Kind, Project, FQDN       string
	Status, GitRepository, GitBranch, Git string
	BuildPack                             string // nixpacks, dockerfile, dockercompose, dockerimage… (vide : inconnu)
	Link                                  string // adresse dans l'interface de Coolify
	// Backup : les sauvegardes planifiées d'une base ; nil : non lues (autre genre, API plus
	// ancienne, jeton sans droit).
	Backup *CoolifyBackup
}

// CoolifyBackup : ce que Coolify dit des sauvegardes planifiées d'une base.
type CoolifyBackup struct {
	Scheduled   int       // sauvegardes planifiées actives
	Runs        int       // exécutions lues
	LastSuccess time.Time // dernière exécution réussie (zéro : aucune)
	NoRuns      bool      // une planification active rendue sans ses exécutions : dernière réussite inconnue
}

type coolifyBackupRow struct {
	Scheduled int    `json:"scheduled"`
	Runs      int    `json:"runs,omitempty"`
	Last      string `json:"last,omitempty"`
	NoRuns    bool   `json:"no_runs,omitempty"`
}

func (b *CoolifyBackup) text() string {
	if b == nil {
		return ""
	}
	row := coolifyBackupRow{Scheduled: b.Scheduled, Runs: b.Runs, NoRuns: b.NoRuns}
	if !b.LastSuccess.IsZero() {
		row.Last = b.LastSuccess.UTC().Format(time.RFC3339)
	}
	out, _ := json.Marshal(row)
	return string(out)
}

func parseCoolifyBackup(s string) *CoolifyBackup {
	var row coolifyBackupRow
	if s == "" || json.Unmarshal([]byte(s), &row) != nil {
		return nil
	}
	return &CoolifyBackup{Scheduled: row.Scheduled, Runs: row.Runs, LastSuccess: ParseTime(row.Last), NoRuns: row.NoRuns}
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
				git_repository, git_branch, git_commit, link, build_pack, backup) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				r.UUID, r.ID, r.Name, r.Kind, r.Project, r.FQDN, r.Status, r.GitRepository, r.GitBranch, r.Git, r.Link, r.BuildPack, r.Backup.text()); err != nil {
				return err
			}
		}
		return nil
	})
}

// CoolifyResources lit la liste mémorisée.
func (s *Store) CoolifyResources(ctx context.Context) ([]CoolifyResource, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, uuid, name, kind, project, fqdn, status, git_repository, git_branch, git_commit, link, build_pack, backup FROM coolify_resources`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CoolifyResource
	for rows.Next() {
		var r CoolifyResource
		var backup string
		if err := rows.Scan(&r.ID, &r.UUID, &r.Name, &r.Kind, &r.Project, &r.FQDN, &r.Status, &r.GitRepository, &r.GitBranch, &r.Git, &r.Link, &r.BuildPack, &backup); err != nil {
			return nil, err
		}
		r.Backup = parseCoolifyBackup(backup)
		out = append(out, r)
	}
	return out, rows.Err()
}

// ForgetMachines retire les machines dont le nom commence par prefix (instances d'un
// hôte Incus) et qui ne sont pas dans keep : leurs cibles disparaissent (les décisions de
// suivi restent, et reviennent avec l'instance si elle redémarre). Renvoie les noms retirés.
func (s *Store) ForgetMachines(ctx context.Context, prefix string, keep map[string]bool) ([]string, error) {
	var gone []string
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var err error
		gone, err = idsNotIn(ctx, tx, keep, `SELECT name FROM nodes WHERE role = ? AND substr(name, 1, ?) = ?`, RolePrimary, len(prefix), prefix)
		if err != nil {
			return err
		}
		return execEach(ctx, tx, gone, `DELETE FROM targets WHERE node = ?`, `DELETE FROM nodes WHERE name = ?`, `DELETE FROM scan_sources WHERE reporter = ?`)
	})
	if err != nil || len(gone) == 0 {
		return gone, err
	}
	return gone, s.PruneSources(ctx)
}

const nodeAlertsSchema = `
CREATE TABLE IF NOT EXISTS node_alerts (
	name TEXT PRIMARY KEY,
	since TEXT NOT NULL
);
`

// SilentNodes renvoie les machines déjà signalées comme silencieuses, et depuis quand.
func (s *Store) SilentNodes(ctx context.Context) (map[string]time.Time, error) {
	out := map[string]time.Time{}
	err := s.each(ctx, `SELECT name, since FROM node_alerts`, func(r *sql.Rows) error {
		var n, at string
		if err := r.Scan(&n, &at); err != nil {
			return err
		}
		out[n] = ParseTime(at)
		return nil
	})
	return out, err
}

// SetSilentNodes note les machines signalées silencieuses et oublie celles revenues.
func (s *Store) SetSilentNodes(ctx context.Context, silenced, back []string, now time.Time) error {
	if len(silenced) == 0 && len(back) == 0 {
		return nil
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, n := range silenced {
			if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO node_alerts(name, since) VALUES (?, ?)`, n, now.UTC().Format(time.RFC3339)); err != nil {
				return err
			}
		}
		for _, n := range back {
			if _, err := tx.ExecContext(ctx, `DELETE FROM node_alerts WHERE name = ?`, n); err != nil {
				return err
			}
		}
		return nil
	})
}
