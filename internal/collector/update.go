package collector

import (
	"context"
	"log/slog"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// UpdateCheckEvery est l'intervalle de vérification des nouvelles versions.
const UpdateCheckEvery = 6 * time.Hour

// updateTick vérifie périodiquement la dernière version publiée et lance la mise à jour
// demandée depuis le dashboard. Elle ne fait rien si les fonctions ne sont pas fournies.
func (c *Collector) updateTick(ctx context.Context, lastCheck *time.Time) {
	if c.UpdateCheck != nil && time.Since(*lastCheck) >= UpdateCheckEvery {
		*lastCheck = time.Now()
		if _, err := c.UpdateCheck(ctx); err != nil {
			slog.Warn("vérification de version", "erreur", err)
		}
	}
	req, err := c.Store.TakeMeta(ctx, store.MetaUpdateRequest)
	if err != nil || req == "" || c.UpdateStart == nil {
		return
	}
	slog.Info("mise à jour demandée depuis le dashboard")
	if err := c.UpdateStart(ctx); err != nil {
		slog.Error("mise à jour", "erreur", err)
		_ = c.Store.SetMeta(ctx, store.MetaUpdateState, "error")
		_ = c.Store.SetMeta(ctx, store.MetaUpdateMessage, err.Error())
	}
}
