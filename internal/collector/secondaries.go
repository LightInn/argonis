package collector

import (
	"context"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/store"
)

// NodeLister rend les machines connues du principal (store.Store.Nodes).
type NodeLister func(ctx context.Context) ([]store.Node, error)

// silentAfter : au-delà, un secondaire qui n'a rien envoyé est tenu pour arrêté. Trois
// intervalles annoncés, et jamais moins de trois heures (défaut d'une heure).
func silentAfter(n store.Node) time.Duration {
	return max(3*n.Interval, 3*time.Hour)
}

// liveSecondary rend le secondaire « name » s'il est appairé, non révoqué, et a envoyé un
// inventaire récemment. Sans liste (nodes nil), aucun n'est tenu pour vivant.
func liveSecondary(ctx context.Context, nodes NodeLister, name string, now time.Time) (store.Node, bool) {
	if nodes == nil || name == "" {
		return store.Node{}, false
	}
	list, err := nodes(ctx)
	if err != nil {
		return store.Node{}, false
	}
	for _, n := range list {
		if n.Name == name && n.Role == store.RoleSecondary && !n.Revoked {
			return n, !n.LastSeen.IsZero() && now.Sub(n.LastSeen) < silentAfter(n)
		}
	}
	return store.Node{}, false
}

// envValue lit la dernière valeur de k dans des fichiers d'environnement (les suivants l'emportent).
func envValue(k string, files ...[]byte) string {
	v := ""
	for _, b := range files {
		for _, line := range strings.Split(string(b), "\n") {
			key, val, ok := strings.Cut(strings.TrimSpace(line), "=")
			if ok && strings.TrimSpace(key) == k {
				v = strings.Trim(strings.TrimSpace(val), `"'`)
			}
		}
	}
	return v
}

// secondaryName : le nom sous lequel un secondaire se présente au principal
// (ARGONIS_NODE_NAME, sinon son nom d'hôte, comme config.FromEnv).
func secondaryName(env, hostname string) string {
	if n := env; n != "" {
		return config.SanitizeNodeName(n)
	}
	return config.SanitizeNodeName(strings.TrimSpace(hostname))
}
