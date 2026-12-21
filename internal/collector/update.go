package collector

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/notify"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/update"
)

// autoUpdate lance l'installation d'une nouvelle version publiée quand le réglage est actif.
// Chaque version n'est tentée qu'une fois : un échec n'est pas répété en boucle, l'installation
// manuelle reste possible depuis le dashboard.
func (c *Collector) autoUpdate(ctx context.Context, latest string) {
	if !c.AutoUpdate || c.UpdateStart == nil || latest == "" || !update.Official(c.Version) || !update.Newer(c.Version, latest) {
		return
	}
	if tried, _ := c.Store.Meta(ctx, store.MetaUpdateAuto); tried == latest {
		return
	}
	if st, _ := c.Store.UpdateState(ctx); st == "running" {
		return
	}
	_ = c.Store.SetMeta(ctx, store.MetaUpdateAuto, latest)
	slog.Info("mise à jour automatique", "de", c.Version, "vers", latest)
	_ = c.Store.StartUpdate(ctx, "")
	if err := c.UpdateStart(ctx); err != nil {
		slog.Error("mise à jour automatique", "erreur", err)
		_ = c.Store.SetMeta(ctx, store.MetaUpdateState, stateError)
		_ = c.Store.SetMeta(ctx, store.MetaUpdateMessage, err.Error())
	}
}

// testAlertTick envoie un message de test aux destinations quand le dashboard le demande.
func (c *Collector) testAlertTick(ctx context.Context) {
	req, err := c.Store.TakeMeta(ctx, store.MetaNotifyTest)
	if err != nil || req == "" {
		return
	}
	res := "aucune destination d'alerte configurée"
	if n := c.Notifier; n != nil && len(n.Hooks) > 0 {
		var errs []string
		for _, h := range n.Hooks {
			if err := n.Sender.Send(ctx, h, notify.Alert{Test: true, Link: n.Link}); err != nil {
				errs = append(errs, err.Error())
			}
		}
		res = fmt.Sprintf("ok : %d destination(s)", len(n.Hooks))
		if len(errs) > 0 {
			res = "échec : " + strings.Join(errs, " ; ")
		}
	}
	_ = c.Store.SetMeta(ctx, store.MetaNotifyTestRes, time.Now().UTC().Format(time.RFC3339)+"|"+res)
}

// UpdateCheckEvery est l'intervalle de vérification des nouvelles versions. Le dashboard
// peut aussi demander une vérification immédiate (MetaUpdateCheckReq).
const UpdateCheckEvery = time.Hour

// updateTick vérifie périodiquement la dernière version publiée et lance la mise à jour
// demandée depuis le dashboard. Elle ne fait rien si les fonctions ne sont pas fournies.
func (c *Collector) updateTick(ctx context.Context, lastCheck *time.Time) {
	forced, _ := c.Store.TakeMeta(ctx, store.MetaUpdateCheckReq)
	if c.UpdateCheck != nil && (forced != "" || time.Since(*lastCheck) >= UpdateCheckEvery) {
		*lastCheck = time.Now()
		// Ce que le geste « Argonis en retard » doit savoir du principal : sa version, depuis
		// quand, et s'il s'installe seul (le dashboard n'a pas accès à cette configuration).
		if err := c.Store.NoteArgonisSelf(ctx, c.Version, c.AutoUpdate && c.UpdateStart != nil, time.Now()); err != nil {
			slog.Warn("version du collecteur", "erreur", err)
		}
		tag, err := c.UpdateCheck(ctx)
		if err != nil {
			slog.Warn("vérification de version", "erreur", err)
		} else {
			c.autoUpdate(ctx, tag)
		}
	}
	c.takeUpdateRequest(ctx)
}

// takeUpdateRequest lance la mise à jour demandée depuis le dashboard. Un échec de lancement
// est écrit dans l'état : sinon l'écran resterait sur « en cours ».
func (c *Collector) takeUpdateRequest(ctx context.Context) {
	req, err := c.Store.TakeMeta(ctx, store.MetaUpdateRequest)
	if err != nil || req == "" || c.UpdateStart == nil {
		return
	}
	slog.Info("mise à jour demandée depuis le dashboard")
	if err := c.UpdateStart(ctx); err != nil {
		slog.Error("mise à jour", "erreur", err)
		_ = c.Store.SetMeta(ctx, store.MetaUpdateState, stateError)
		_ = c.Store.SetMeta(ctx, store.MetaUpdateMessage, err.Error())
	}
}

// takeRestartRequest lance le redémarrage demandé depuis le dashboard. Le redémarrage
// emporte ce processus : il est mené par une unité systemd à part (voir RestartStart).
func (c *Collector) takeRestartRequest(ctx context.Context) {
	req, err := c.Store.TakeMeta(ctx, store.MetaRestartRequest)
	if err != nil || req == "" || c.RestartStart == nil {
		return
	}
	slog.Info("redémarrage demandé depuis le dashboard")
	if err := c.RestartStart(ctx); err != nil {
		slog.Error("redémarrage", "erreur", err)
	}
}

// watchUpdateRequests surveille la demande du dashboard à part de la boucle des analyses :
// une analyse dure des minutes, et la demande attendait sa fin. Elle ne touche à aucun
// réglage rechargé par la boucle : seul le lancement se fait ici.
func (c *Collector) watchUpdateRequests(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		c.takeUpdateRequest(ctx)
		c.takeRestartRequest(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
