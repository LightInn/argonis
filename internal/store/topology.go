package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// Topologie déclarée d'une cible : son rôle dans l'application et la coupure qu'elle
// tolère. Le rôle est deviné d'après l'image tant qu'il n'est pas fixé à la main ; la
// coupure tolérée ne se devine pas. Les deux servent aux options de remédiation.
const (
	RoleProxy    = "proxy"    // reverse proxy, répartiteur de charge, passerelle
	RoleDatabase = "database" // base de données, file de messages, stockage
	RoleCache    = "cache"
	RoleApp      = "app" // application exposée ou interne
	RoleWorker   = "worker"
	RoleInfra    = "infra" // hôte, orchestrateur, supervision

	OutageNone    = "none"    // aucune coupure tolérée
	OutageMinutes = "minutes" // quelques minutes (redémarrage)
	OutageHours   = "hours"   // plusieurs heures
	OutageAny     = "any"     // peut rester arrêtée
)

// Roles et Outages listent les valeurs dans l'ordre de l'interface.
var (
	Roles   = []string{RoleProxy, RoleApp, RoleWorker, RoleDatabase, RoleCache, RoleInfra}
	Outages = []string{OutageNone, OutageMinutes, OutageHours, OutageAny}
)

// RoleLabel donne le libellé d'un rôle.
func RoleLabel(r string) string {
	switch r {
	case RoleProxy:
		return "proxy / passerelle"
	case RoleDatabase:
		return "base de données"
	case RoleCache:
		return "cache"
	case RoleApp:
		return "application"
	case RoleWorker:
		return "tâches de fond"
	case RoleInfra:
		return "infrastructure"
	}
	return "inconnu"
}

// OutageLabel donne le libellé d'une coupure tolérée.
func OutageLabel(o string) string {
	switch o {
	case OutageNone:
		return "aucune coupure"
	case OutageMinutes:
		return "quelques minutes"
	case OutageHours:
		return "plusieurs heures"
	case OutageAny:
		return "peut rester arrêtée"
	}
	return "non déclarée"
}

var roleHints = []struct {
	role  string
	words []string
}{
	{RoleProxy, []string{"traefik", "nginx", "caddy", "haproxy", "envoy", "ingress", "apisix", "kong", "cloudflared", "pomerium", "oauth2-proxy"}},
	{RoleDatabase, []string{"postgres", "mysql", "mariadb", "mongo", "clickhouse", "cockroach", "influx", "timescale", "minio", "rabbitmq", "kafka", "nats", "elasticsearch", "opensearch", "etcd", "cassandra", "supabase/postgres"}},
	{RoleCache, []string{"redis", "valkey", "keydb", "memcached", "dragonfly"}},
	{RoleWorker, []string{"worker", "cron", "queue", "sidekiq", "celery", "horizon", "scheduler"}},
	{RoleInfra, []string{"coredns", "kube-", "metrics-server", "local-path", "prometheus", "grafana", "loki", "promtail", "node-exporter", "cadvisor", "watchtower", "portainer", "coollabsio", "argocd", "flux", "cert-manager", "sentinel"}},
}

// GuessRole devine le rôle d'une cible d'après son type, son image et son nom.
func GuessRole(kind, image, name string) string {
	if kind == KindHost || kind == "vm" {
		return RoleInfra
	}
	s := strings.ToLower(image + " " + name)
	for _, h := range roleHints {
		for _, w := range h.words {
			if strings.Contains(s, w) {
				return h.role
			}
		}
	}
	return RoleApp
}

// Topology est la topologie d'une cible, telle que déclarée et telle qu'appliquée.
type Topology struct {
	RoleSet string // rôle fixé à la main ("" : deviné)
	Role    string // rôle appliqué
	Outage  string // coupure tolérée ("" : non déclarée)
}

// SetTopology fixe le rôle ("auto" ou "" : deviné) et la coupure tolérée d'une cible.
func (s *Store) SetTopology(ctx context.Context, targetID, role, outage string) error {
	defer s.InvalidateReadCache()
	if role == "auto" {
		role = ""
	}
	if role != "" && RoleLabel(role) == "inconnu" {
		return fmt.Errorf("%w : rôle %q", ErrInvalid, role)
	}
	if outage != "" && OutageLabel(outage) == "non déclarée" {
		return fmt.Errorf("%w : coupure %q", ErrInvalid, outage)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE targets SET id=id WHERE id=?`, targetID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO target_settings(target_id, role, outage) VALUES (?, ?, ?)
		ON CONFLICT(target_id) DO UPDATE SET role=excluded.role, outage=excluded.outage`, targetID, role, outage)
	return err
}

// TopologyOf renvoie la topologie d'une cible présente.
func (s *Store) TopologyOf(ctx context.Context, targetID string) (Topology, error) {
	var kind, image, name string
	if err := s.db.QueryRowContext(ctx, `SELECT kind, image, name FROM targets WHERE id=?`, targetID).Scan(&kind, &image, &name); err != nil {
		return Topology{}, err
	}
	var tp Topology
	err := s.db.QueryRowContext(ctx, `SELECT role, outage FROM target_settings WHERE target_id=?`, targetID).Scan(&tp.RoleSet, &tp.Outage)
	if err != nil && err != sql.ErrNoRows {
		return Topology{}, err
	}
	tp.Role = tp.RoleSet
	if tp.Role == "" {
		tp.Role = GuessRole(kind, image, name)
	}
	return tp, nil
}
