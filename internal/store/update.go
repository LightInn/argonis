package store

import (
	"context"
	"time"
)

// UpdateTimeout : au-delà, une mise à jour toujours « en cours » est réputée perdue.
// Télécharger (10 minutes au plus), vérifier et installer le binaire prend en général une à deux minutes ; si le processus
// qui la mène disparaît sans rien écrire (tué, machine redémarrée, demande jamais prise),
// l'état resterait « en cours » et bloquerait toute nouvelle demande.
const UpdateTimeout = 8 * time.Minute

// StartUpdate note qu'une mise à jour commence (message facultatif).
func (s *Store) StartUpdate(ctx context.Context, msg string) error {
	if err := s.SetMeta(ctx, MetaUpdateSince, time.Now().UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	if err := s.SetMeta(ctx, MetaUpdateMessage, msg); err != nil {
		return err
	}
	return s.SetMeta(ctx, MetaUpdateState, "running")
}

// UpdateState renvoie l'état de la mise à jour (running, ok, error ou vide) et son message.
// Une mise à jour en cours depuis plus de UpdateTimeout est rendue comme un échec, pour
// qu'elle puisse être relancée.
func (s *Store) UpdateState(ctx context.Context) (state, msg string) {
	state, _ = s.Meta(ctx, MetaUpdateState)
	msg, _ = s.Meta(ctx, MetaUpdateMessage)
	if state != "running" {
		return state, msg
	}
	since, _ := s.Meta(ctx, MetaUpdateSince)
	t, err := time.Parse(time.RFC3339, since)
	if err != nil || time.Since(t) > UpdateTimeout {
		return "error", "la mise à jour n'a pas abouti (aucune nouvelle depuis plus de 8 minutes) : relancez-la, ou lancez « sudo argonis update » sur la machine"
	}
	return state, msg
}
