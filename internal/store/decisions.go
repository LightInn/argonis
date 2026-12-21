package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Qui décide : une décision de suivi garde son auteur pour l'audit (« qu'avez-vous accepté,
// quand, pourquoi, et qui »). Le nom est figé au moment de la décision : une passkey renommée
// ou supprimée ensuite ne change pas ce que l'historique en dit.

// Façons de s'authentifier qui prennent des décisions.
const (
	ActorPasskey  = "passkey"
	ActorPassword = "password"
	ActorDevice   = "device"
	ActorLocal    = "local" // dashboard en boucle locale, ouvert sans connexion
)

type actorKey struct{}

type actor struct{ kind, id string }

// WithActor dit qui fait les écritures de ctx : une passkey ou un appareil (id), ou le mot de
// passe du dashboard (id vide).
func WithActor(ctx context.Context, kind, id string) context.Context {
	return context.WithValue(ctx, actorKey{}, actor{kind, id})
}

// actorLabel : l'auteur tel qu'il s'écrit dans la décision (« passkey « nom » », « mot de
// passe », « appareil « nom » ») ; "" quand ctx ne le dit pas.
func actorLabel(ctx context.Context, tx *sql.Tx) (string, error) {
	a, _ := ctx.Value(actorKey{}).(actor)
	var table, prefix string
	switch a.kind {
	case ActorPassword:
		return "mot de passe", nil
	case ActorLocal:
		return "accès local sans connexion", nil
	case ActorPasskey:
		table, prefix = "passkeys", "passkey"
	case ActorDevice:
		table, prefix = "devices", "appareil"
	default:
		return "", nil
	}
	var name string
	err := tx.QueryRowContext(ctx, `SELECT name FROM `+table+` WHERE id=?`, a.id).Scan(&name) // table fixée ci-dessus, jamais venue de la requête
	if errors.Is(err, sql.ErrNoRows) || (err == nil && name == "") {
		return prefix, nil
	}
	if err != nil {
		return "", err
	}
	return prefix + " « " + name + " »", nil
}

// Decision : quand et par qui le suivi d'un constat a été décidé pour la dernière fois.
type Decision struct {
	At time.Time
	By string // "" : décision antérieure à v0.20, ou prise sans auteur connu
}

// DecisionKey : un constat, par sa cible et sa faille.
type DecisionKey struct{ TargetID, VulnID string }

// DecisionsOf : la date et l'auteur des décisions de ces constats, ceux qui en ont une. Bornée
// aux constats donnés (déjà restreints au périmètre de la lecture), elle ne lit rien d'autre.
func (s *Store) DecisionsOf(ctx context.Context, found []*Finding) (map[DecisionKey]Decision, error) {
	want := map[DecisionKey]bool{}
	for _, f := range found {
		if f.Status != "" && f.Status != StatusOpen {
			want[DecisionKey{f.TargetID, f.VulnID}] = true
		}
	}
	if len(want) == 0 {
		return map[DecisionKey]Decision{}, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT target_id, vuln_id, updated_at, decided_by FROM triage`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[DecisionKey]Decision, len(want))
	for rows.Next() {
		var k DecisionKey
		var at, by string
		if err := rows.Scan(&k.TargetID, &k.VulnID, &at, &by); err != nil {
			return nil, err
		}
		if want[k] {
			d := Decision{By: by}
			d.At, _ = time.Parse(time.RFC3339, at)
			out[k] = d
		}
	}
	return out, rows.Err()
}

// DecidedGestes : pour chaque constat que tait une décision en vigueur sur un geste entier
// (« Reconstruire 16 projets » : risque accepté), ce geste, qui porte sa décision. Ces
// décisions ne changent pas le statut des failles : sans elles, l'audit ne les verrait pas.
func (p ActionPlan) DecidedGestes(found []*Finding) map[DecisionKey]*Action {
	on := map[string][]*Action{} // cible → gestes décidés qui la touchent
	for i := range p.Actions {
		a := &p.Actions[i]
		if !a.Decided() {
			continue
		}
		for _, t := range a.Targets {
			on[t.ID] = append(on[t.ID], a)
		}
	}
	out := map[DecisionKey]*Action{}
	if len(on) == 0 {
		return out
	}
	for _, f := range found {
		for _, a := range on[f.TargetID] {
			if a.Silences(f) {
				out[DecisionKey{f.TargetID, f.VulnID}] = a
				break
			}
		}
	}
	return out
}
