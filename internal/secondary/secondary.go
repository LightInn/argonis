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
	if err := os.MkdirAll(filepath.Dir(configPath), 0o755); err != nil { //nolint:gosec // G301 : /etc/argonis, lisible comme /etc ; le fichier, lui, est en 0600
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

	// Follow met cette machine à jour quand le principal tourne sur une version plus récente
	// (nil : ne rien faire). Il rend la main une fois la mise à jour finie : réussie, elle
	// redémarre ce service ; une erreur dit pourquoi elle a échoué, ou n'a rien installé.
	Follow func(ctx context.Context) error

	// Intrusion : le contrôle d'intrusion de cette machine, envoyé au principal (nil : aucun).
	Intrusion *IntrusionPlan

	// Dernière tentative de suivre le principal : vers quelle version, quand, et sa raison
	// d'échec (envoyée au principal avec chaque envoi, tant qu'elle tient).
	followFor string
	followAt  time.Time
	followErr string
}

// RunOnce inventorie la machine et l'envoie au principal en plusieurs fois : d'abord
// l'hôte et la liste des conteneurs, sans image (la machine apparaît tout de suite),
// puis les images à analyser par lots de ImageBatch. Chaque lot reçu est acquis : une
// coupure (redémarrage, manque de mémoire) ne fait pas tout recommencer au tour suivant.
func (a *Agent) RunOnce(ctx context.Context) error {
	start := time.Now()
	t := a.newTour()
	r, err := t.iv.Build(ctx, noImages)
	if err != nil {
		return err
	}
	if err := t.send(ctx, r); err != nil {
		return err
	}
	// La version du principal vient d'être lue : le suivre maintenant, pas après les images,
	// dont l'analyse peut durer (toutes, quand le principal change de format d'inventaire).
	a.followPrimary(ctx)
	images := 0
	for more := true; more; {
		n, m, err := t.nextBatch(ctx)
		if err != nil {
			return err
		}
		if n > 0 {
			images += n
			slog.Info("lot d'images envoyé", "images", n, "total", images)
		}
		more = m
	}
	slog.Info("inventaire envoyé", "conteneurs", len(r.Containers), "images analysées", images,
		"durée", time.Since(start).Round(time.Second))
	return nil
}

// followPrimary met cette machine à jour quand le principal tourne sur une version plus
// récente (si Follow est donné). Il est appelé à chaque échange qui donne la version du
// principal : premier envoi d'un tour, relève des tâches, tour en échec. Une tentative au plus
// par intervalle d'envoi (15 minutes au moins) pour une même version du principal : un échec
// (réseau, GitHub) est retenté plus tard, sans boucle. Sa raison part au principal avec les
// envois suivants (report.FollowError), qui l'affiche à côté de la version en retard.
func (a *Agent) followPrimary(ctx context.Context) {
	pv := a.Client.PrimaryVersion
	if a.Follow == nil || pv == "" { // principal pas encore joint : sa version est inconnue
		return
	}
	if !update.Newer(a.Version, pv) {
		a.followErr = ""
		return
	}
	if a.followFor == pv && time.Since(a.followAt) < max(a.Interval, followRetry) {
		return
	}
	a.followFor, a.followAt = pv, time.Now()
	slog.Info("le principal est sur une version plus récente, mise à jour", "locale", a.Version, "principal", pv)
	err := a.Follow(ctx)
	if ctx.Err() != nil {
		return // service arrêté pendant la mise à jour : c'est elle qui le redémarre
	}
	if err == nil {
		err = errors.New("rien n'a été installé")
	}
	a.followErr = clipFollow("mise à jour vers " + pv + " en échec : " + err.Error())
	slog.Error("mise à jour suivant le principal", "erreur", err)
}

// followRetry : l'attente minimale avant de retenter de suivre le principal.
const followRetry = 15 * time.Minute

// clipFollow borne la raison d'un échec envoyée au principal.
func clipFollow(s string) string {
	if len(s) <= 500 {
		return s
	}
	return strings.ToValidUTF8(s[:500], "") + "…"
}

// noImages : premier envoi d'un tour, l'hôte et les conteneurs sans aucune image.
func noImages(context.Context, []string) ([]string, error) { return nil, nil }

// tour : un passage d'inventaire, envoyé au principal en plusieurs fois.
type tour struct {
	a        *Agent
	iv       collector.Inventorier
	batch    int
	warnings []string        // avertissements cumulés depuis le début du tour
	sent     map[string]bool // images déjà envoyées pendant ce tour
	more     bool            // le dernier lot choisi en a laissé d'autres
}

func (a *Agent) newTour() *tour {
	t := &tour{a: a, iv: a.Inventorier, batch: a.ImageBatch, sent: map[string]bool{}}
	if t.batch <= 0 {
		t.batch = ImageBatch
	}
	t.iv.ScanHost = onceHost(t.iv.ScanHost) // l'hôte n'est lu qu'une fois par tour
	return t
}

// send envoie une partie du tour ; le principal garde les avertissements du dernier envoi,
// chacun porte donc tous ceux du tour.
func (t *tour) send(ctx context.Context, r report.Report) error {
	r.Node, r.Version, r.IntervalS = t.a.Client.Node, t.a.Version, int64(t.a.Interval/time.Second)
	r.InventoryVersion, r.FollowError = store.InventoryVersion, t.a.followErr
	t.warnings = append(t.warnings, r.Warnings...)
	r.Warnings = t.warnings
	return t.a.Client.Send(ctx, r)
}

// nextBatch analyse et envoie le lot d'images suivant ; il renvoie le nombre d'images
// envoyées et s'il en reste.
func (t *tour) nextBatch(ctx context.Context) (n int, more bool, err error) {
	t.more = false
	r, err := t.iv.Build(ctx, t.pick)
	if err != nil || len(r.Images) == 0 {
		return 0, false, err
	}
	if err := t.send(ctx, r); err != nil {
		return 0, false, err
	}
	for id := range r.Images {
		t.sent[id] = true
	}
	return len(r.Images), t.more, nil
}

// pick choisit le lot parmi les images que le principal n'a pas encore.
func (t *tour) pick(ctx context.Context, ids []string) ([]string, error) {
	missing, err := t.a.Client.Missing(ctx, ids)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, id := range missing {
		if t.sent[id] { // déjà envoyée dans ce tour : le principal ne l'a pas gardée
			continue
		}
		if len(out) == t.batch {
			t.more = true
			break
		}
		out = append(out, id)
	}
	return out, nil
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
	if polling {
		polling, next = a.hello(ctx)
	}
	for {
		if !time.Now().Before(next) {
			next = time.Now().Add(a.round(ctx))
		}
		if stopped(ctx) {
			return nil
		}
		a.intrusionTick(ctx)
		wait := time.Until(next)
		if polling {
			var inventoried bool
			if polling, inventoried = a.pollTask(ctx); inventoried {
				next = time.Now().Add(a.Interval)
			}
			wait = min(time.Until(next), poll)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

// hello : signe de vie avant le premier inventaire, qui peut durer. Le principal sait que le
// service tourne, dans quelle version, et peut déjà lui demander une mise à jour. next est
// l'heure du prochain inventaire (zéro : tout de suite).
func (a *Agent) hello(ctx context.Context) (polling bool, next time.Time) {
	polling, inventoried := a.pollTask(ctx)
	if inventoried {
		next = time.Now().Add(a.Interval)
	}
	return polling, next
}

// pollTask vient chercher une tâche chez le principal et l'exécute. Il renvoie si le
// pilotage reste possible (un principal trop ancien ne le connaît pas) et si un
// inventaire vient d'être envoyé.
func (a *Agent) pollTask(ctx context.Context) (keep, inventoried bool) {
	t, err := a.Client.Poll(ctx, a.Version)
	switch {
	case errors.Is(err, link.ErrNoTasks):
		slog.Info("pilotage indisponible", "raison", err)
		return false, false
	case err != nil:
		if !stopped(ctx) {
			slog.Debug("tâches du principal", "erreur", err)
		}
		return true, false
	case t != nil:
		return true, a.do(ctx, *t)
	}
	// Le principal vient de donner sa version : dès le démarrage (hello), et chaque minute
	// entre deux tours, un principal mis à jour est suivi sans attendre le tour suivant.
	a.followPrimary(ctx)
	return true, false
}

// round fait un tour d'inventaire et renvoie l'attente avant le suivant.
func (a *Agent) round(ctx context.Context) time.Duration {
	err := a.RunOnce(ctx)
	if err == nil || ctx.Err() != nil {
		return a.Interval
	}
	// Un tour qui échoue ne doit pas enfermer la machine dans sa version : si le principal en
	// tourne une plus récente, le correctif y est peut-être (une tentative par intervalle).
	a.followPrimary(ctx)
	if a.followErr != "" {
		err = fmt.Errorf("%w ; %s", err, a.followErr)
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
