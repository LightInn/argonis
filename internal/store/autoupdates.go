package store

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

// Mises à jour automatiques des hôtes (unattended-upgrades, dnf-automatic), voir
// internal/autoupdate : le geste de l'hôte en tient compte (autoUpdateAction).
const autoUpdatesSchema = `
CREATE TABLE IF NOT EXISTS host_updates (
	target_id TEXT PRIMARY KEY,
	tool TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 0,
	security_only INTEGER NOT NULL DEFAULT 0,
	last_run TEXT NOT NULL DEFAULT '',
	lists INTEGER NOT NULL DEFAULT 0,
	pending TEXT NOT NULL DEFAULT ''
);
`

// ReplaceAutoUpdates enregistre l'outil de mise à jour automatique d'un hôte ; nil (aucun
// outil, secondaire plus ancien) l'efface. Une réécriture à l'identique ne change rien.
func (s *Store) ReplaceAutoUpdates(ctx context.Context, targetID string, a *report.AutoUpdates) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM host_updates WHERE target_id NOT IN (SELECT id FROM targets)`); err != nil {
			return err
		}
		if a == nil {
			_, err := tx.ExecContext(ctx, `DELETE FROM host_updates WHERE target_id = ?`, targetID)
			return err
		}
		last := ""
		if !a.LastRun.IsZero() {
			last = a.LastRun.UTC().Format(time.RFC3339)
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO host_updates(target_id, tool, enabled, security_only, last_run, lists, pending)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(target_id) DO UPDATE SET tool = excluded.tool, enabled = excluded.enabled, security_only = excluded.security_only,
	last_run = excluded.last_run, lists = excluded.lists, pending = excluded.pending
WHERE tool IS NOT excluded.tool OR enabled IS NOT excluded.enabled OR security_only IS NOT excluded.security_only
	OR last_run IS NOT excluded.last_run OR lists IS NOT excluded.lists OR pending IS NOT excluded.pending`,
			targetID, a.Tool, a.Enabled, a.SecurityOnly, last, a.Lists, strings.Join(a.Pending, " "))
		return err
	})
}

// hostAuto : l'outil de mise à jour automatique d'un hôte, tel qu'enregistré.
type hostAuto struct {
	tool         string
	enabled      bool
	securityOnly bool
	lastRun      time.Time
	lists        bool
	pending      map[string]bool
}

// covers : l'outil installera de lui-même la version corrigée de ce paquet source. apt : le
// paquet a une version en attente dans la poche de sécurité (lue sur la machine) ; dnf : les
// avis de RHEL, AlmaLinux et Rocky sont des errata de sécurité, que dnf-automatic installe.
func (h *hostAuto) covers(pkg string) bool {
	if h.tool == report.AutoDNF {
		return true
	}
	return h.lists && h.pending[pkg]
}

// loadAutoUpdates lit les outils de mise à jour automatique actifs, par cible.
func (s *Store) loadAutoUpdates(ctx context.Context) (map[string]*hostAuto, error) {
	out := map[string]*hostAuto{}
	err := s.each(ctx, `SELECT target_id, tool, enabled, security_only, last_run, lists, pending FROM host_updates WHERE enabled = 1`, func(r *sql.Rows) error {
		var id, last, pending string
		h := &hostAuto{pending: map[string]bool{}}
		if err := r.Scan(&id, &h.tool, &h.enabled, &h.securityOnly, &last, &h.lists, &pending); err != nil {
			return err
		}
		h.lastRun, _ = time.Parse(time.RFC3339, last)
		for _, p := range strings.Fields(pending) {
			h.pending[p] = true
		}
		out[id] = h
		return nil
	})
	return out, err
}
