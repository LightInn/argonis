package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"
)

// Redéploiement d'une ressource Coolify depuis un geste : le web dépose la demande (une ligne
// de redeploys, puis le signal meta redeploy_request), le collecteur, seul à détenir le jeton
// de redéploiement, la prend, l'exécute et y range le résultat. La table est aussi le journal :
// qui a demandé quoi, quand, et ce qu'il en est advenu. Elle n'entre pas dans data_gen.
const redeploySchema = `
CREATE TABLE IF NOT EXISTS redeploys (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	at TEXT NOT NULL,
	who TEXT NOT NULL DEFAULT '',
	action_id TEXT NOT NULL DEFAULT '',
	action_title TEXT NOT NULL DEFAULT '',
	uuid TEXT NOT NULL,
	name TEXT NOT NULL DEFAULT '',
	rebuild INTEGER NOT NULL DEFAULT 0,
	state TEXT NOT NULL,
	message TEXT NOT NULL DEFAULT '',
	deployment TEXT NOT NULL DEFAULT '',
	done_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS redeploys_uuid ON redeploys(uuid, id);
`

// MetaRedeployRequest : signal déposé par le web, consommé par le collecteur, quand des
// redéploiements attendent (leurs lignes sont à l'état RedeployPending).
const MetaRedeployRequest = "redeploy_request"

// États d'un redéploiement.
const (
	RedeployPending  = "pending"  // déposé, le collecteur ne l'a pas encore pris
	RedeployStarting = "starting" // pris par le collecteur, demande en route vers Coolify
	RedeployRunning  = "running"  // accepté par Coolify, déploiement en cours
	RedeployOK       = "ok"
	RedeployError    = "error"
)

// redeployKeep : lignes gardées au journal.
const redeployKeep = 500

// RedeployExpire : une demande que le collecteur n'a pas prise dans ce délai n'est jamais
// exécutée (un collecteur arrêté ne redéploie pas la production des heures plus tard).
const RedeployExpire = 10 * time.Minute

// RedeployExpired : message d'une demande expirée.
const RedeployExpired = "Demande expirée : le collecteur ne l'a pas prise dans les 10 minutes, rien n'a été fait. Redemandez si besoin."

// Refus d'une demande (le texte est montré tel quel).
var (
	ErrRedeployNotFound = errors.New("geste ou ressource Coolify introuvable : le plan a changé, rechargez la page")
	ErrRedeployBusy     = errors.New("un redéploiement de cette ressource est déjà en cours : attendez son résultat")
)

// Redeploy est une demande de redéploiement et son issue.
type Redeploy struct {
	ID          int64
	At          time.Time
	Who         string // qui l'a demandé (passkey, mot de passe), et d'où
	ActionID    string
	ActionTitle string
	UUID        string // ressource Coolify
	Name        string // son nom, pour le journal et la confirmation
	Rebuild     bool   // geste de reconstruction : Coolify reconstruit sans cache
	State       string // RedeployPending, RedeployStarting, RedeployRunning, RedeployOK, RedeployError
	Message     string
	Deployment  string // identifiant du déploiement chez Coolify
	DoneAt      time.Time
}

// Active : la demande attend le collecteur ou Coolify.
func (r Redeploy) Active() bool {
	return r.State == RedeployPending || r.State == RedeployStarting || r.State == RedeployRunning
}

// Expired : la demande attend le collecteur depuis plus de RedeployExpire ; elle ne partira pas.
func (r Redeploy) Expired(now time.Time) bool {
	return r.State == RedeployPending && now.Sub(r.At) > RedeployExpire
}

// ActionCoolify est une ressource Coolify d'une cible du geste : Coolify sait la redéployer.
type ActionCoolify struct {
	UUID, Name, Kind string
}

// Redeployable : les gestes qu'un redéploiement dans Coolify accomplit (retélécharger
// l'image, reconstruire).
func Redeployable(kind string) bool { return kind == ActImage || kind == ActRebuild }

// PlannedRedeploy relit dans le plan d'action actuel le geste actionID et sa ressource Coolify
// uuid : titre, nom, et reconstruction ou non selon le genre du geste. ErrRedeployNotFound si
// le geste n'existe plus ou ne vise pas cette ressource. Le web s'en sert pour accepter une
// demande, le collecteur pour la revérifier avant d'agir : une ligne écrite en base par un autre
// chemin que le dashboard ne fait redéployer que ce qu'un geste du plan demande.
func (s *Store) PlannedRedeploy(ctx context.Context, actionID, uuid string) (Redeploy, error) {
	plan, err := s.Actions(ctx, "", "")
	if err != nil {
		return Redeploy{}, err
	}
	i := slices.IndexFunc(plan.Actions, func(a Action) bool { return a.ID == actionID })
	if i < 0 {
		return Redeploy{}, ErrRedeployNotFound
	}
	a := &plan.Actions[i]
	j := slices.IndexFunc(a.CoolifyResources, func(c ActionCoolify) bool { return c.UUID == uuid })
	if j < 0 {
		return Redeploy{}, ErrRedeployNotFound
	}
	return Redeploy{ActionID: a.ID, ActionTitle: a.Title, UUID: uuid, Name: a.CoolifyResources[j].Name, Rebuild: a.Kind == ActRebuild}, nil
}

// RequestRedeploy vérifie, d'après le plan d'action actuel, que la ressource est bien une de
// celles du geste, puis dépose la demande pour le collecteur. Tout vient du plan, jamais du
// client : le formulaire ne désigne que le geste et la ressource.
func (s *Store) RequestRedeploy(ctx context.Context, actionID, uuid, who string) (Redeploy, error) {
	r, err := s.PlannedRedeploy(ctx, actionID, uuid)
	if err != nil {
		return Redeploy{}, err
	}
	r.At, r.Who, r.State = time.Now().UTC(), who, RedeployPending
	err = s.tx(ctx, func(tx *sql.Tx) error {
		cutoff := ts(r.At.Add(-RedeployExpire))
		if _, err := tx.ExecContext(ctx, `UPDATE redeploys SET state = ?, message = ?, done_at = ? WHERE state = ? AND at < ?`,
			RedeployError, RedeployExpired, ts(r.At), RedeployPending, cutoff); err != nil {
			return err
		}
		var busy int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM redeploys WHERE uuid = ? AND state IN (?, ?, ?)`, uuid, RedeployPending, RedeployStarting, RedeployRunning).Scan(&busy); err != nil {
			return err
		}
		if busy > 0 {
			return ErrRedeployBusy
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO redeploys(at, who, action_id, action_title, uuid, name, rebuild, state) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			ts(r.At), r.Who, r.ActionID, r.ActionTitle, r.UUID, r.Name, r.Rebuild, r.State)
		if err != nil {
			return err
		}
		r.ID, _ = res.LastInsertId()
		if _, err := tx.ExecContext(ctx, `DELETE FROM redeploys WHERE id <= ? - ?`, r.ID, redeployKeep); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES(?, '1') ON CONFLICT(key) DO UPDATE SET value = excluded.value`, MetaRedeployRequest)
		return err
	})
	return r, err
}

const redeployCols = `id, at, who, action_id, action_title, uuid, name, rebuild, state, message, deployment, done_at`

func (s *Store) redeploys(ctx context.Context, q string, args ...any) ([]Redeploy, error) {
	var out []Redeploy
	err := s.each(ctx, `SELECT `+redeployCols+` FROM redeploys `+q, func(rows *sql.Rows) error {
		var r Redeploy
		var at, done string
		if err := rows.Scan(&r.ID, &at, &r.Who, &r.ActionID, &r.ActionTitle, &r.UUID, &r.Name, &r.Rebuild, &r.State, &r.Message, &r.Deployment, &done); err != nil {
			return err
		}
		r.At, r.DoneAt = ParseTime(at), ParseTime(done)
		out = append(out, r)
		return nil
	}, args...)
	return out, err
}

// Redeploys : le journal, les n dernières demandes d'abord.
func (s *Store) Redeploys(ctx context.Context, n int) ([]Redeploy, error) {
	return s.redeploys(ctx, `ORDER BY id DESC LIMIT ?`, n)
}

// LastRedeploy : la dernière demande pour cette ressource.
func (s *Store) LastRedeploy(ctx context.Context, uuid string) (Redeploy, bool, error) {
	rs, err := s.redeploys(ctx, `WHERE uuid = ? ORDER BY id DESC LIMIT 1`, uuid)
	if err != nil || len(rs) == 0 {
		return Redeploy{}, false, err
	}
	return rs[0], true, nil
}

// ActiveRedeploys : les demandes en attente ou en cours, les plus anciennes d'abord (collecteur).
func (s *Store) ActiveRedeploys(ctx context.Context) ([]Redeploy, error) {
	return s.redeploys(ctx, `WHERE state IN (?, ?, ?) ORDER BY id`, RedeployPending, RedeployStarting, RedeployRunning)
}

// SetRedeploy range l'avancement d'une demande (collecteur), avec le nom, le titre et la
// reconstruction relus dans le plan avant d'agir : le journal dit ce qui est parti chez Coolify.
func (s *Store) SetRedeploy(ctx context.Context, r Redeploy) error {
	done := ""
	if !r.DoneAt.IsZero() {
		done = ts(r.DoneAt)
	}
	_, err := s.exec(ctx, `UPDATE redeploys SET state = ?, message = ?, deployment = ?, done_at = ?, name = ?, action_title = ?, rebuild = ? WHERE id = ?`,
		r.State, r.Message, r.Deployment, done, r.Name, r.ActionTitle, r.Rebuild, r.ID)
	return err
}

// ActionKind : le genre d'un geste d'après son identifiant (« image|… »).
func ActionKind(id string) string {
	kind, _, _ := strings.Cut(id, "|")
	return kind
}

// CoolifyResource lit une ressource listée par le Coolify relié.
func (s *Store) CoolifyResource(ctx context.Context, uuid string) (ActionCoolify, bool, error) {
	if uuid == "" {
		return ActionCoolify{}, false, nil
	}
	c := ActionCoolify{UUID: uuid}
	err := s.db.QueryRowContext(ctx, `SELECT name, kind FROM coolify_resources WHERE uuid = ?`, uuid).Scan(&c.Name, &c.Kind)
	if errors.Is(err, sql.ErrNoRows) {
		return ActionCoolify{}, false, nil
	}
	return c, err == nil, err
}
