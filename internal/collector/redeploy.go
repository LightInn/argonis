package collector

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"
	"unicode"

	"github.com/LightInn/argonis/internal/coolify"
	"github.com/LightInn/argonis/internal/store"
)

// CoolifyDeployAPI est la partie du client Coolify qui agit : redéployer une ressource et
// suivre le déploiement. Elle a son propre jeton (permission « deploy »), jamais celui de lecture.
type CoolifyDeployAPI interface {
	Deploy(ctx context.Context, uuid string, rebuild bool) (coolify.Deployment, error)
	DeploymentStatus(ctx context.Context, deployment string) (string, error)
}

// Bornes du suivi d'un redéploiement.
const (
	redeployEvery   = 3 * time.Second  // le dashboard attend : la demande part vite
	redeployTimeout = 30 * time.Minute // un déploiement sans fin connue passé ce délai est dit tel
)

// Redeployer exécute les redéploiements demandés depuis un geste. Il tourne à part de la boucle
// d'analyse : une analyse de plusieurs minutes ne fait pas attendre la demande. Sa
// configuration se change à chaud (Apply), comme les autres réglages.
type Redeployer struct {
	Store *store.Store
	Now   func() time.Time // nil : time.Now

	mu  sync.Mutex
	api CoolifyDeployAPI // nil : redéploiement désactivé (réglage, adresse ou jeton)
	why string           // pourquoi il l'est, dit à la demande refusée
}

// Apply règle le client de redéploiement ; nil le désactive, why dit pourquoi.
func (r *Redeployer) Apply(api CoolifyDeployAPI, why string) {
	r.mu.Lock()
	r.api, r.why = api, why
	r.mu.Unlock()
}

func (r *Redeployer) client() (CoolifyDeployAPI, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.api == nil && r.why == "" {
		return nil, "le redéploiement n'est pas encore configuré dans le collecteur"
	}
	return r.api, r.why
}

func (r *Redeployer) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Loop sert les demandes jusqu'à la fin de ctx.
func (r *Redeployer) Loop(ctx context.Context) {
	t := time.NewTicker(redeployEvery)
	defer t.Stop()
	watch := true // au démarrage : reprendre ce qu'un collecteur arrêté a laissé en cours
	for {
		watch = r.Tick(ctx, watch)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Tick prend les demandes déposées et suit les déploiements en cours. watch : des
// déploiements sont peut-être en cours ; sans signal ni suivi, rien n'est lu. Rend s'il faut
// encore suivre au prochain tour.
func (r *Redeployer) Tick(ctx context.Context, watch bool) bool {
	if signal, _ := r.Store.TakeMeta(ctx, store.MetaRedeployRequest); signal == "" && !watch {
		return false
	}
	active, err := r.Store.ActiveRedeploys(ctx)
	if err != nil {
		slog.Warn("redéploiements", "erreur", err)
		return true
	}
	api, why := r.client()
	running := false
	for _, d := range active {
		switch {
		case d.Expired(r.now()):
			r.finish(ctx, d, false, store.RedeployExpired)
		case d.State == store.RedeployStarting:
			// start l'écrit avant d'appeler Coolify et le remplace dans le même tour : en voir un,
			// c'est qu'un collecteur s'est arrêté pendant l'appel. Ne pas redemander.
			r.finish(ctx, d, false, "Issue inconnue : le collecteur s'est arrêté pendant l'envoi à Coolify, qui a peut-être redéployé. Voyez la ressource dans Coolify avant de redemander.")
		case d.State == store.RedeployPending && api == nil:
			r.finish(ctx, d, false, "Impossible : "+why+".")
		case d.State == store.RedeployPending:
			running = r.start(ctx, api, d) || running
		case api == nil:
			r.finish(ctx, d, false, "Suivi interrompu : "+why+". Voyez le déploiement dans Coolify.")
		default:
			running = r.follow(ctx, api, d) || running
		}
	}
	return running
}

// start revérifie la demande contre le plan, puis demande le déploiement ; rend vrai si Coolify
// l'a pris et qu'il faut le suivre.
func (r *Redeployer) start(ctx context.Context, api CoolifyDeployAPI, d store.Redeploy) bool {
	// La ligne vient de la base, que le dashboard écrit : seul ce qu'un geste du plan demande
	// part chez Coolify, avec le nom et la reconstruction tirés du plan, pas de la ligne.
	planned, err := r.Store.PlannedRedeploy(ctx, d.ActionID, d.UUID)
	switch {
	case errors.Is(err, store.ErrRedeployNotFound):
		slog.Warn("redéploiement refusé : hors du plan d'action", "ressource", d.UUID, "geste", d.ActionID, "demandé par", d.Who)
		r.finish(ctx, d, false, "Refusé : ce geste ne vise plus cette ressource dans le plan d'action (le plan a changé depuis la demande). Rien n'a été fait.")
		return false
	case err != nil:
		slog.Warn("redéploiements", "erreur", err)
		return true // réessayé au prochain tour, tant que la demande n'expire pas
	}
	d.Name, d.Rebuild, d.ActionTitle = planned.Name, planned.Rebuild, planned.ActionTitle
	d.State = store.RedeployStarting
	if err := r.Store.SetRedeploy(ctx, d); err != nil {
		slog.Warn("redéploiements", "erreur", err)
		return true // sans cette trace, pas d'appel : un arrêt ensuite redéploierait deux fois
	}
	dep, err := api.Deploy(ctx, d.UUID, d.Rebuild)
	if err != nil {
		slog.Warn("redéploiement refusé", "ressource", d.Name, "demandé par", d.Who, "erreur", err)
		msg := sentence(err.Error()) + "."
		var he *coolify.HTTPError
		if !errors.As(err, &he) {
			// Pas de réponse de Coolify : la demande lui est peut-être parvenue.
			msg = "Issue inconnue : " + err.Error() + ". Coolify a peut-être reçu la demande : voyez la ressource dans Coolify avant de redemander."
		}
		r.finish(ctx, d, false, msg)
		return false
	}
	slog.Info("redéploiement demandé à Coolify", "ressource", d.Name, "demandé par", d.Who, "déploiement", dep.UUID)
	if dep.UUID == "" {
		// Coolify ne donne pas de déploiement à suivre (service, base) : il a pris la demande.
		r.finish(ctx, d, true, "Coolify a pris la demande"+said(dep.Message)+".")
		return false
	}
	d.State, d.Deployment, d.Message = store.RedeployRunning, dep.UUID, "Coolify redéploie"+said(dep.Message)+"…"
	if err := r.Store.SetRedeploy(ctx, d); err != nil {
		slog.Warn("redéploiements", "erreur", err)
	}
	return true
}

// follow lit l'état du déploiement ; rend vrai s'il est toujours en cours.
func (r *Redeployer) follow(ctx context.Context, api CoolifyDeployAPI, d store.Redeploy) bool {
	status, err := api.DeploymentStatus(ctx, d.Deployment)
	switch {
	case errors.Is(err, coolify.ErrNoStatus):
		r.finish(ctx, d, true, "Coolify a pris la demande, sans en donner l'avancement : voyez la ressource dans Coolify.")
		return false
	case err != nil:
		slog.Debug("suivi du redéploiement", "ressource", d.Name, "erreur", err)
	default:
		if ended, ok := coolify.Ended(status); ended {
			msg := "Redéployé par Coolify."
			if !ok {
				msg = "Le déploiement a échoué dans Coolify (" + status + ") : son journal dit pourquoi."
			}
			r.finish(ctx, d, ok, msg)
			return false
		}
	}
	if r.now().Sub(d.At) > redeployTimeout {
		r.finish(ctx, d, false, "Coolify n'a pas fini en 30 minutes : voyez le déploiement dans Coolify.")
		return false
	}
	return true
}

// finish range l'issue. Un redéploiement réussi demande une nouvelle analyse : le geste
// disparaît du plan s'il est accompli, et reste sinon.
func (r *Redeployer) finish(ctx context.Context, d store.Redeploy, ok bool, msg string) {
	d.State, d.Message, d.DoneAt = store.RedeployError, msg, r.now().UTC()
	if ok {
		d.State = store.RedeployOK
		if err := r.Store.RequestScan(ctx, KindFull); err == nil {
			d.Message += " Nouvelle analyse demandée : le geste disparaît s'il est accompli."
		}
	}
	if err := r.Store.SetRedeploy(ctx, d); err != nil {
		slog.Warn("redéploiements", "erreur", err)
	}
}

// sentence met une majuscule au message d'erreur, montré tel quel sur le geste.
func sentence(s string) string {
	if s == "" {
		return s
	}
	r := []rune(s)
	r[0] = unicode.ToUpper(r[0])
	return string(r)
}

func said(msg string) string {
	if msg == "" {
		return ""
	}
	return " (« " + coolify.Short(msg, 120) + " »)"
}
