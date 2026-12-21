package remote

import (
	"github.com/LightInn/argonis/internal/scanerr"
	"github.com/LightInn/argonis/internal/store"
)

// ActionUnread : pour un geste `unread` (ajouté en v0.17), des cibles qu'Argonis n'a jamais
// pu lire, groupées par registre (registry) ou par machine (node) et par cause : `denied`,
// `missing`, `too_large`, `timeout`, `rate_limited`, `unreachable` ou `other`. Leurs failles
// sont inconnues, pas absentes.
type ActionUnread struct {
	Cause      string   `json:"cause"`
	CauseLabel string   `json:"cause_label"`
	Registry   string   `json:"registry,omitempty"`
	Node       string   `json:"node,omitempty"`
	Host       bool     `json:"host"` // l'inventaire de la machine elle-même
	Images     []string `json:"images"`
	Error      string   `json:"error"` // le message d'un des échecs, tel que relevé
}

func unreadOf(c *store.ActionUnread) *ActionUnread {
	if c == nil {
		return nil
	}
	return &ActionUnread{
		Cause: c.Cause, CauseLabel: scanerr.Label(c.Cause), Registry: c.Registry, Node: c.Node,
		Host: c.Host, Images: nonNil(c.Images), Error: c.Error,
	}
}
