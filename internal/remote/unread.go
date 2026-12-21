package remote

import (
	"time"

	"github.com/LightInn/argonis/internal/scanerr"
	"github.com/LightInn/argonis/internal/store"
)

// ActionUnread : pour un geste `unread` (ajouté en v0.17), des cibles qu'Argonis n'a jamais
// pu lire, groupées par registre (registry) ou par machine (node) et par cause : `denied`,
// `missing`, `too_large`, `timeout`, `rate_limited`, `unreachable` ou `other`. Leurs failles
// sont inconnues, pas absentes. Depuis v0.18, la cause `source` désigne une source entière
// qui n'a pas été lue (source) : node est alors la machine qui la lit.
type ActionUnread struct {
	Cause      string        `json:"cause"`
	CauseLabel string        `json:"cause_label"`
	Registry   string        `json:"registry,omitempty"`
	Node       string        `json:"node,omitempty"`
	Host       bool          `json:"host"` // l'inventaire de la machine elle-même
	Images     []string      `json:"images"`
	Error      string        `json:"error"`            // le message d'un des échecs, tel que relevé
	Source     *UnreadSource `json:"source,omitempty"` // v0.18 : la source non lue
}

// UnreadSource : une source qui n'a pas été lue en entier à sa dernière analyse.
type UnreadSource struct {
	Kind     string     `json:"kind"`                // docker, kubernetes, incus, proxmox, coolify, conteneurs (secondaire ancien)
	Name     string     `json:"name,omitempty"`      // le cluster Kubernetes
	KubeNode string     `json:"kube_node,omitempty"` // le nœud dont la machine lit les pods
	Label    string     `json:"label"`               // « Kubernetes du cluster prod »
	Cause    string     `json:"cause,omitempty"`     // « 403 sur /api/v1/pods » ; vide si la source répond
	Failures int        `json:"failures"`            // analyses d'affilée sans la lire (0 : elle répond)
	Since    *time.Time `json:"since,omitempty"`     // la première de ces analyses
	Items    int        `json:"items"`               // ce qu'elle a donné : conteneurs, instances, ressources
	Unread   int        `json:"unread,omitempty"`    // instances listées dont les paquets n'ont pas pu être lus
}

func unreadOf(c *store.ActionUnread) *ActionUnread {
	if c == nil {
		return nil
	}
	out := &ActionUnread{
		Cause: c.Cause, CauseLabel: scanerr.Label(c.Cause), Registry: c.Registry, Node: c.Node,
		Host: c.Host, Images: nonNil(c.Images), Error: c.Error,
	}
	if s := c.Source; s != nil {
		out.CauseLabel = "source non lue"
		out.Source = &UnreadSource{Kind: s.Kind, Name: s.Name, KubeNode: s.Node, Label: s.Label(), Failures: s.Failures, Items: s.Items, Unread: s.Unread}
		if s.Failing() {
			out.Source.Cause = s.Cause()
			out.Source.Since = &s.Since
		}
	}
	return out
}
