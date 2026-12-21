package collector

import (
	"cmp"
	"context"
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
		res = "ok : " + count(len(n.Hooks), "destination", "destinations")
		if len(errs) > 0 {
			res = "échec : " + strings.Join(errs, " ; ")
		}
	}
	_ = c.Store.SetMeta(ctx, store.MetaNotifyTestRes, time.Now().UTC().Format(time.RFC3339)+"|"+res)
}

// UpdateCheckEvery est l'intervalle de vérification des nouvelles versions quand Argonis peut
// s'installer lui-même ; VersionCheckEvery celui de la simple lecture, quand il ne le peut pas
// (Kubernetes, ARGONIS_SELF_UPDATE=false). Le dashboard peut aussi demander une vérification
// immédiate (MetaUpdateCheckReq).
const (
	UpdateCheckEvery  = time.Hour
	VersionCheckEvery = 24 * time.Hour
)

// checkEvery : l'intervalle de vérification de la dernière version (0 : aucune). Coupée
// (VersionCheck faux), elle ne reste que pour l'installation automatique, qui en a besoin.
func (c *Collector) checkEvery() time.Duration {
	switch {
	case c.UpdateCheck == nil:
		return 0
	case c.AutoUpdate && c.UpdateStart != nil:
		return UpdateCheckEvery
	case !c.VersionCheck:
		return 0
	case c.UpdateStart != nil:
		return UpdateCheckEvery
	}
	return VersionCheckEvery
}

// updateTick vérifie périodiquement la dernière version publiée et lance la mise à jour
// demandée depuis le dashboard. Elle ne fait rien si les fonctions ne sont pas fournies.
func (c *Collector) updateTick(ctx context.Context, lastCheck *time.Time) {
	forced, _ := c.Store.TakeMeta(ctx, store.MetaUpdateCheckReq)
	c.distroTick(ctx, forced != "")
	every := c.checkEvery()
	if c.UpdateCheck != nil && (forced != "" || every > 0 && time.Since(*lastCheck) >= every) {
		*lastCheck = time.Now()
		// Ce que le geste « Argonis en retard » doit savoir du principal : sa version, depuis
		// quand, s'il s'installe seul et sinon qui le met à jour (le dashboard n'a pas accès à
		// cette configuration).
		self := store.ArgonisSelf{Version: c.Version, Auto: c.AutoUpdate && c.UpdateStart != nil}
		if c.UpdateStart == nil {
			self.UpdatedBy, self.Upgrade = cmp.Or(c.UpdatedBy, store.UpdatedByOther), c.UpgradeCommand
		}
		if err := c.Store.NoteArgonisSelf(ctx, self, time.Now()); err != nil {
			slog.Warn("version du collecteur", "erreur", err)
		}
		tag, err := c.UpdateCheck(ctx)
		switch {
		case err != nil && c.UpdateStart == nil:
			// Simple lecture : hors ligne, elle échoue sans bruit et réessaie demain.
			slog.Debug("vérification de version", "erreur", err)
		case err != nil:
			slog.Warn("vérification de version", "erreur", err)
		default:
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

// distroTick lit, une fois par jour (ou sur demande du dashboard), les versions publiées des
// distributions dont un cluster donne la version de ses nœuds. Sans un tel cluster, rien n'est
// lu, et la question se repose dans la minute (le premier inventaire suit le démarrage). Hors ligne, la lecture échoue sans bruit et
// réessaie le lendemain ; la version coupée (VersionCheck), rien ne sort.
func (c *Collector) distroTick(ctx context.Context, forced bool) {
	if c.DistroCheck == nil {
		return
	}
	if !c.VersionCheck {
		// Coupée : les versions déjà lues ne disent plus la dernière ; le geste n'est plus évalué.
		if !c.distroCleared {
			c.distroCleared = c.Store.ClearDistroChannels(ctx) == nil
			c.distroChecked = time.Time{}
		}
		return
	}
	c.distroCleared = false
	if !forced && time.Since(c.distroChecked) < VersionCheckEvery {
		return
	}
	c.distroChecked = time.Now()
	distros, err := c.Store.KubeDistros(ctx)
	if err != nil || len(distros) == 0 {
		c.distroChecked = c.distroChecked.Add(time.Minute - VersionCheckEvery)
		return
	}
	for _, d := range distros {
		ch, err := c.DistroCheck(ctx, d)
		if err != nil {
			slog.Debug("versions publiées de la distribution", "distribution", d, "erreur", err)
			continue
		}
		dc := store.DistroChannels{Stable: ch.Stable, Branches: ch.Branches, Checked: time.Now().UTC()}
		if err := c.Store.SetDistroChannels(ctx, d, dc); err != nil {
			slog.Warn("versions publiées de la distribution", "distribution", d, "erreur", err)
		}
	}
}
