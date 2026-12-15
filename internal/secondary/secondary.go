// Package secondary fait tourner Argonis en mode secondaire : inventaire de la machine
// et envoi au principal. Ni base, ni interface, ni port ouvert, et aucun ordre reçu.
package secondary

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/collector"
	"github.com/LightInn/argonis/internal/link"
	"github.com/LightInn/argonis/internal/update"
)

// Join enregistre cette machine auprès du principal et écrit configPath.
func Join(ctx context.Context, primaryURL, token, node, keyPath, configPath, version string) error {
	if !strings.HasPrefix(primaryURL, "https://") {
		return fmt.Errorf("l'adresse du principal doit commencer par https:// (reçu %q)", primaryURL)
	}
	tok, err := link.ParseToken(token)
	if err != nil {
		return err
	}
	key, err := link.LoadOrCreateKey(keyPath)
	if err != nil {
		return err
	}
	c := link.NewClient(primaryURL, tok.Pin, node, key)
	if err := c.Join(ctx, tok.Secret, version); err != nil {
		return err
	}
	conf := fmt.Sprintf(`# Écrit par "argonis secondary join" le %s.
ARGONIS_PRIMARY_URL=%s
ARGONIS_PRIMARY_PIN=%s
ARGONIS_NODE_NAME=%s
ARGONIS_NODE_KEY=%s
`, time.Now().Format("2006-01-02 15:04"), strings.TrimRight(primaryURL, "/"), tok.Pin, node, keyPath)
	if err := os.MkdirAll(filepath.Dir(configPath), 0o755); err != nil {
		return err
	}
	return os.WriteFile(configPath, []byte(conf), 0o600)
}

// Agent envoie l'inventaire au principal à intervalle régulier.
type Agent struct {
	collector.Inventorier
	Client   *link.Client
	Version  string
	Interval time.Duration

	// Follow lance la mise à jour de cette machine quand le principal tourne sur une
	// version plus récente (nil : ne rien faire).
	Follow func(ctx context.Context) error
}

// RunOnce inventorie la machine et envoie le rapport.
func (a *Agent) RunOnce(ctx context.Context) error {
	start := time.Now()
	r, err := a.Build(ctx, a.Client.Missing)
	if err != nil {
		return err
	}
	r.Node, r.Version, r.IntervalS = a.Client.Node, a.Version, int64(a.Interval/time.Second)
	if err := a.Client.Send(ctx, r); err != nil {
		return err
	}
	slog.Info("inventaire envoyé", "conteneurs", len(r.Containers), "images analysées", len(r.Images),
		"durée", time.Since(start).Round(time.Second))
	if a.Follow != nil && update.Newer(a.Version, a.Client.PrimaryVersion) {
		slog.Info("le principal est sur une version plus récente, mise à jour", "locale", a.Version, "principal", a.Client.PrimaryVersion)
		if err := a.Follow(ctx); err != nil {
			slog.Error("mise à jour suivant le principal", "erreur", err)
		}
	}
	return nil
}

// Loop envoie un inventaire au démarrage puis à chaque intervalle ; en cas d'échec,
// nouvel essai au bout de 5 minutes.
func (a *Agent) Loop(ctx context.Context) error {
	for {
		wait := a.Interval
		if err := a.RunOnce(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			slog.Error("envoi au principal", "erreur", err)
			wait = min(a.Interval, 5*time.Minute)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}
