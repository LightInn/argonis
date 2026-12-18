// Package secondary fait tourner Argonis en mode secondaire : inventaire de la machine
// et envoi au principal. Ni base, ni interface, ni port ouvert, et aucun ordre reçu.
package secondary

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/collector"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/link"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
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

// ImageBatch est le nombre d'images par envoi : assez petit pour qu'un envoi aboutisse
// vite et ne pèse pas en mémoire, assez grand pour ne pas multiplier les requêtes.
const ImageBatch = 5

// Agent envoie l'inventaire au principal à intervalle régulier.
type Agent struct {
	collector.Inventorier
	Client   *link.Client
	Version  string
	Interval time.Duration
	// ImageBatch : images analysées puis envoyées par envoi (0 : ImageBatch).
	ImageBatch int

	// RemoteControl : venir chercher les tâches demandées depuis le dashboard du principal
	// (scanner, redémarrer, mettre à jour). ARGONIS_REMOTE_CONTROL=false le coupe.
	RemoteControl bool
	PollEvery     time.Duration // 0 : PollEvery
	// Restart et Update lancent le redémarrage du service et la mise à jour vers la
	// dernière release officielle (nil : tâche refusée).
	Restart, Update func(ctx context.Context) error

	// Follow lance la mise à jour de cette machine quand le principal tourne sur une
	// version plus récente (nil : ne rien faire).
	Follow func(ctx context.Context) error
}

// RunOnce inventorie la machine et l'envoie au principal en plusieurs fois : d'abord
// l'hôte et la liste des conteneurs, sans image (la machine apparaît tout de suite),
// puis les images à analyser par lots de ImageBatch. Chaque lot reçu est acquis : une
// coupure (redémarrage, manque de mémoire) ne fait pas tout recommencer au tour suivant.
func (a *Agent) RunOnce(ctx context.Context) error {
	start := time.Now()
	batch := a.ImageBatch
	if batch <= 0 {
		batch = ImageBatch
	}
	iv := a.Inventorier
	iv.ScanHost = onceHost(iv.ScanHost) // l'hôte n'est lu qu'une fois par tour
	var warnings []string
	send := func(r report.Report) error {
		r.Node, r.Version, r.IntervalS = a.Client.Node, a.Version, int64(a.Interval/time.Second)
		warnings = append(warnings, r.Warnings...)
		r.Warnings = warnings // le principal garde les avertissements du dernier envoi : tous ceux du tour
		return a.Client.Send(ctx, r)
	}

	none := func(context.Context, []string) ([]string, error) { return nil, nil }
	r, err := iv.Build(ctx, none)
	if err != nil {
		return err
	}
	if err := send(r); err != nil {
		return err
	}
	containers, images := len(r.Containers), 0
	sent := map[string]bool{}
	for {
		var more bool
		pick := func(ctx context.Context, ids []string) ([]string, error) {
			missing, err := a.Client.Missing(ctx, ids)
			if err != nil {
				return nil, err
			}
			var out []string
			for _, id := range missing {
				if sent[id] { // déjà envoyée dans ce tour : le principal ne l'a pas gardée
					continue
				}
				if len(out) == batch {
					more = true
					break
				}
				out = append(out, id)
			}
			return out, nil
		}
		r, err := iv.Build(ctx, pick)
		if err != nil {
			return err
		}
		if len(r.Images) == 0 {
			break
		}
		if err := send(r); err != nil {
			return err
		}
		for id := range r.Images {
			sent[id] = true
		}
		images += len(r.Images)
		slog.Info("lot d'images envoyé", "images", len(r.Images), "total", images)
		if !more {
			break
		}
	}
	slog.Info("inventaire envoyé", "conteneurs", containers, "images analysées", images,
		"durée", time.Since(start).Round(time.Second))
	if a.Follow != nil && update.Newer(a.Version, a.Client.PrimaryVersion) {
		slog.Info("le principal est sur une version plus récente, mise à jour", "locale", a.Version, "principal", a.Client.PrimaryVersion)
		if err := a.Follow(ctx); err != nil {
			slog.Error("mise à jour suivant le principal", "erreur", err)
		}
	}
	return nil
}

// onceHost garde le premier inventaire de l'hôte et le resservira aux lots suivants.
func onceHost(scan func(ctx context.Context, root string) ([]inventory.Package, error)) func(ctx context.Context, root string) ([]inventory.Package, error) {
	if scan == nil {
		scan = inventory.ScanHost
	}
	var (
		done bool
		pkgs []inventory.Package
		err  error
	)
	return func(ctx context.Context, root string) ([]inventory.Package, error) {
		if !done {
			pkgs, err = scan(ctx, root)
			done = ctx.Err() == nil
		}
		return pkgs, err
	}
}

// PollEvery est la fréquence à laquelle le secondaire vient chercher ses tâches.
const PollEvery = time.Minute

// Loop envoie un inventaire au démarrage puis à chaque intervalle ; en cas d'échec,
// nouvel essai au bout de 5 minutes. Entre deux, si le pilotage est actif, il vient
// chercher chaque minute les tâches demandées depuis le dashboard du principal.
func (a *Agent) Loop(ctx context.Context) error {
	poll := a.PollEvery
	if poll <= 0 {
		poll = PollEvery
	}
	polling := a.RemoteControl
	var next time.Time // prochain inventaire dû (zéro : tout de suite)
	for {
		if !time.Now().Before(next) {
			next = time.Now().Add(a.round(ctx))
		}
		if stopped(ctx) {
			return nil
		}
		if polling {
			t, err := a.Client.Poll(ctx, a.Version)
			switch {
			case errors.Is(err, link.ErrNoTasks):
				slog.Info("pilotage indisponible : " + err.Error())
				polling = false
			case err != nil:
				if stopped(ctx) {
					return nil
				}
				slog.Debug("tâches du principal", "erreur", err)
			case t != nil:
				if a.do(ctx, *t) {
					next = time.Now().Add(a.Interval)
				}
			}
		}
		wait := time.Until(next)
		if polling && wait > poll {
			wait = poll
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

// round fait un tour d'inventaire et renvoie l'attente avant le suivant.
func (a *Agent) round(ctx context.Context) time.Duration {
	err := a.RunOnce(ctx)
	if err == nil || ctx.Err() != nil {
		return a.Interval
	}
	a.reportError(ctx, err)
	return min(a.Interval, 5*time.Minute)
}

func (a *Agent) reportError(ctx context.Context, err error) {
	slog.Error("envoi au principal", "erreur", err)
	// Le principal saura pourquoi cette machine se tait (s'il est joignable).
	if rerr := a.Client.ReportError(ctx, a.Version, err); rerr != nil {
		slog.Warn("échec non signalé au principal", "erreur", rerr)
	}
}

// do exécute une tâche de la liste fermée et en rapporte l'issue. Il renvoie vrai si un
// inventaire vient d'être envoyé.
func (a *Agent) do(ctx context.Context, t link.Task) (inventoried bool) {
	slog.Info("tâche demandée par le principal", "tâche", t.Kind)
	done := func(ok bool, msg string) {
		if err := a.Client.Done(context.WithoutCancel(ctx), t.ID, ok, msg); err != nil {
			slog.Warn("issue de la tâche non rapportée", "tâche", t.Kind, "erreur", err)
		}
	}
	// Redémarrage et mise à jour emportent ce processus : l'issue est rapportée avant,
	// la réussite se lit ensuite dans la version et le dernier inventaire de la machine.
	launch := func(f func(context.Context) error, what string) {
		if f == nil {
			done(false, what+" impossible sur cette machine (service non géré par systemd)")
			return
		}
		done(true, what+" lancé(e) depuis "+a.Version)
		if err := f(ctx); err != nil {
			slog.Error(what, "erreur", err)
			done(false, what+" : "+err.Error())
		}
	}
	switch t.Kind {
	case store.TaskScan:
		start := time.Now()
		if err := a.RunOnce(ctx); err != nil {
			if ctx.Err() == nil {
				a.reportError(ctx, err)
			}
			done(false, err.Error())
			return false
		}
		done(true, "inventaire envoyé en "+time.Since(start).Round(time.Second).String())
		return true
	case store.TaskRestart:
		launch(a.Restart, "redémarrage")
	case store.TaskUpdate:
		launch(a.Update, "mise à jour")
	default:
		done(false, "tâche inconnue de cette version ("+a.Version+") : "+t.Kind)
	}
	return false
}

// stopped dit si le service s'arrête : une fin demandée, pas une erreur.
func stopped(ctx context.Context) bool { return ctx.Err() != nil }
