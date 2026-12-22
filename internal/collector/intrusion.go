package collector

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/ingest"
	"github.com/LightInn/argonis/internal/intrusion"
	"github.com/LightInn/argonis/internal/notify"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
)

// Contrôles d'intrusion : au moins une fois par 24 h, chaque machine est lue pour y chercher
// des signes d'une intrusion déjà en place (voir internal/intrusion). Le passage est conçu
// pour ne jamais gêner les applications : une machine à la fois, un fichier à la fois, débit
// plafonné, priorité CPU minimale, à l'heure creuse, avec un budget de temps par machine.

// IntrusionTarget est une machine à contrôler et la manière de lire ses fichiers.
type IntrusionTarget struct {
	Node   string
	Reader intrusion.Reader
	// On : où lancer les remèdes de ses alertes (« incus exec web1 » pour une instance, vide
	// pour l'hôte) : une commande lancée sur l'hôte toucherait le fichier de même nom de l'hôte.
	On intrusion.On
}

// IntrusionSource est implémentée par les MachineSource qui savent lire les fichiers de leurs
// machines (instances Incus). host est le nom de l'hôte local.
type IntrusionSource interface {
	IntrusionTargets(ctx context.Context, host string) ([]IntrusionTarget, []string, error)
}

// Valeurs par défaut du budget de performance.
const (
	defaultIntrusionFilesPerSec = 50
	defaultIntrusionBytesPerSec = 5 << 20
	defaultIntrusionBudget      = 10 * time.Minute
	defaultIntrusionPause       = 2 * time.Second
	// intrusionRetryEvery : l'attente avant de refaire un passage dont un contrôle n'a pas
	// abouti pour une cause passagère (intrusion.ErrSlow : machine trop chargée), au plus
	// intrusionRetryMax fois d'affilée ; ensuite, le passage du lendemain.
	intrusionRetryEvery = 15 * time.Minute
	intrusionRetryMax   = 3
	// scanQuietMax : l'attente au plus, avant une lecture coûteuse (journalctl), qu'une
	// analyse en cours rende la main. Au-delà, la lecture part quand même.
	scanQuietMax = 3 * time.Minute
)

// scanQuietStep : tous les combien scanQuiet regarde si l'analyse a rendu la main.
var scanQuietStep = 5 * time.Second

// IntrusionDue : intrusionDue, pour un secondaire qui planifie son propre passage.
func IntrusionDue(now, last time.Time, every time.Duration, hour int) bool {
	return intrusionDue(now, last, every, hour)
}

// intrusionDue décide si un passage planifié doit démarrer. Pour 24 h d'intervalle ou plus, on
// vise l'heure creuse : le prochain créneau est le premier « hour:00 » au moins 12 h avant
// last+every. Un passage lancé en plein jour (démarrage, « Contrôler maintenant », panne) se
// recale ainsi sur l'heure creuse au passage suivant, sans dériver ; un créneau manqué (machine
// éteinte) se rattrape dès que le collecteur tourne.
func intrusionDue(now, last time.Time, every time.Duration, hour int) bool {
	if every <= 0 {
		return false
	}
	if last.IsZero() {
		return true
	}
	if every < 24*time.Hour {
		return now.Sub(last) >= every
	}
	t := last.Add(every - 12*time.Hour).In(now.Location())
	slot := time.Date(t.Year(), t.Month(), t.Day(), hour, 0, 0, 0, now.Location())
	if slot.Before(t) {
		slot = slot.AddDate(0, 0, 1)
	}
	return !now.Before(slot)
}

// intrusionConfig fige les réglages d'un passage : le rechargement des réglages remplace les
// champs du collecteur pendant que le passage (de plusieurs minutes) tourne.
type intrusionConfig struct {
	sources       []MachineSource
	notifier      *notify.Notifier
	alertMin      string
	hostRoot      string
	local         bool
	checks        []intrusion.Check
	budget, pause time.Duration
	files, bytes  int
	node          string
	version       string // version d'Argonis : une mise à jour regroupe les alertes du tour
}

func (c *Collector) intrusionSnapshot() intrusionConfig {
	cfg := intrusionConfig{
		sources: append([]MachineSource(nil), c.Sources...), notifier: c.Notifier, alertMin: c.IntrusionAlertMin,
		hostRoot: c.HostRoot, local: c.IntrusionLocal, checks: c.IntrusionChecks, budget: c.IntrusionBudget, pause: c.IntrusionPause,
		files: c.IntrusionRate.FilesPerSec, bytes: c.IntrusionRate.BytesPerSec, node: c.NodeName(), version: c.Version,
	}
	if cfg.files == 0 && cfg.bytes == 0 {
		cfg.files, cfg.bytes = defaultIntrusionFilesPerSec, defaultIntrusionBytesPerSec
	}
	if cfg.checks == nil {
		cfg.checks = intrusion.Stage1()
	}
	if cfg.budget == 0 {
		cfg.budget = defaultIntrusionBudget
	}
	if cfg.pause == 0 {
		cfg.pause = defaultIntrusionPause
	}
	return cfg
}

// startIntrusion lance un passage s'il est dû ou demandé, sans jamais bloquer la boucle
// principale ni superposer deux passages.
func (c *Collector) startIntrusion(ctx context.Context) {
	req, _ := c.Store.TakeMeta(ctx, store.MetaIntrusionRequest)
	if c.intrusionBusy.Load() || c.scanning.Load() {
		if req != "" { // la demande attendra la fin du passage en cours
			_ = c.Store.SetMeta(ctx, store.MetaIntrusionRequest, req)
		}
		return
	}
	last, _ := c.Store.Meta(ctx, store.MetaIntrusionLast)
	now := time.Now()
	redo := req == "" && c.redoAfterUpdate(ctx, last)
	at := c.intrusionRetryAt.Load()
	retry := req == "" && at != 0 && !now.Before(time.Unix(0, at))
	if req == "" && !redo && !retry && !intrusionDue(now, store.ParseTime(last), c.IntrusionEvery, c.IntrusionHour) {
		return
	}
	if !c.intrusionBusy.CompareAndSwap(false, true) {
		return
	}
	c.intrusionRetryAt.Store(0)
	if retry {
		slog.Info("contrôle d'intrusion refait : un contrôle n'avait pas abouti, la machine était trop chargée", "essai", c.intrusionRetries.Load())
	}
	if redo {
		c.intrusionRedone = true
		slog.Info("contrôle d'intrusion refait après la mise à jour d'Argonis", "version", c.Version)
	}
	_ = c.Store.SetMeta(ctx, store.MetaIntrusionLast, now.UTC().Format(time.RFC3339))
	cfg := c.intrusionSnapshot()
	go func() {
		defer c.intrusionBusy.Store(false)
		defer func() {
			if r := recover(); r != nil {
				slog.Error("contrôle d'intrusion interrompu", "erreur", r)
			}
		}()
		c.runIntrusionWith(ctx, cfg)
	}()
}

// redoAfterUpdate dit si le dernier passage complet est d'une autre version d'Argonis : un
// contrôle qu'elle ne savait pas faire (« impossible ») se refait alors peu après le démarrage,
// sans attendre l'heure creuse du lendemain. Une fois par démarrage : un passage qui ne s'achève
// pas, ou un contrôle qui reste impossible, ne le relance pas à chaque tour.
func (c *Collector) redoAfterUpdate(ctx context.Context, last string) bool {
	if c.intrusionRedone || c.Version == "" || last == "" || c.IntrusionEvery <= 0 {
		return false // jamais lancé : intrusionDue le lance déjà
	}
	prev, err := c.Store.Meta(ctx, store.MetaIntrusionVersion)
	return err == nil && prev != c.Version
}

// intrusionTargets : l'hôte local (hors d'un cluster Kubernetes, où l'on ne lirait que le
// conteneur du collecteur), puis les machines des sources qui savent se laisser lire.
func (*Collector) intrusionTargets(ctx context.Context, cfg intrusionConfig) ([]IntrusionTarget, []string) {
	var out []IntrusionTarget
	var warns []string
	host := cfg.node
	if cfg.local && ingest.ValidNodeName(host) {
		out = append(out, IntrusionTarget{Node: host, Reader: intrusion.LocalReader{Root: cfg.hostRoot}})
	}
	for _, s := range cfg.sources {
		is, ok := s.(IntrusionSource)
		if !ok {
			continue
		}
		ts, w, err := is.IntrusionTargets(ctx, host)
		warns = append(warns, w...)
		if err != nil {
			warns = append(warns, err.Error())
			continue
		}
		out = append(out, ts...)
	}
	return out, warns
}

// runIntrusion contrôle toutes les machines, l'une après l'autre. Il doit tourner dans sa
// propre goroutine : le fil est verrouillé et abaissé à la priorité minimale, puis disparaît avec elle.
func (c *Collector) runIntrusion(ctx context.Context) { c.runIntrusionWith(ctx, c.intrusionSnapshot()) }

func (c *Collector) runIntrusionWith(ctx context.Context, cfg intrusionConfig) {
	release := intrusion.LowPriority()
	defer release()
	targets, warns := c.intrusionTargets(ctx, cfg)
	for _, w := range warns {
		slog.Warn("contrôle d'intrusion", "avertissement", w)
	}
	// Juste après une mise à jour d'Argonis, un contrôle qui lit autrement peut faire bouger
	// toutes les machines à la fois : les alertes du tour sont alors regroupées en une seule.
	prev, _ := c.Store.Meta(ctx, store.MetaIntrusionVersion)
	updated := prev != "" && cfg.version != "" && prev != cfg.version
	var held []notify.Event
	defer func() { c.flushIntrusionAlerts(context.WithoutCancel(ctx), cfg, held, updated) }()
	pause := cfg.pause
	slow := false
	defer func() { c.planRetry(slow) }()
	for i, tg := range targets {
		if !pauseBefore(ctx, i, pause) {
			return
		}
		ev, ok, first, retry := c.closingPass(ctx, cfg, tg)
		slow = slow || retry
		switch {
		case !ok:
		case first || updated: // mise en route ou mise à jour : regroupées en fin de tour
			held = append(held, ev)
		default:
			c.sendIntrusion(context.WithoutCancel(ctx), cfg, ev)
		}
	}
	if cfg.version != "" {
		_ = c.Store.SetMeta(context.WithoutCancel(ctx), store.MetaIntrusionVersion, cfg.version)
	}
}

// pauseBefore : la pause entre deux machines (aucune avant la première). Faux si le service
// s'arrête.
func pauseBefore(ctx context.Context, i int, pause time.Duration) bool {
	if i > 0 && pause > 0 {
		return intrusion.RealClock().Sleep(ctx, pause) == nil
	}
	return ctx.Err() == nil
}

// closingPass : intrusionPass, puis le lecteur est fermé (la racine d'un conteneur, ouverte le
// temps du passage).
func (c *Collector) closingPass(ctx context.Context, cfg intrusionConfig, tg IntrusionTarget) (ev notify.Event, ok, first, retry bool) {
	if cl, closer := tg.Reader.(io.Closer); closer {
		defer func() { _ = cl.Close() }()
	}
	return c.intrusionPass(ctx, cfg, tg)
}

// IntrusionPass contrôle une machine lue par reader et rend le passage tel qu'il se range ou
// s'envoie au principal (report.Intrusion), et le bilan brut. Le budget borne aussi les
// lectures en cours (attentes du limiteur, requêtes à l'agent Incus) : une lecture qui ne
// revient pas ne fige pas le passage au-delà du temps alloué. prepare règle l'Env avant le
// passage (classement des éléments) ; nil : tout est classé. Le fil doit être celui du
// passage (LowPriority) : le temps CPU compté est le sien.
func IntrusionPass(ctx context.Context, reader intrusion.Reader, checks []intrusion.Check, cache intrusion.FileCache,
	budget time.Duration, files, bytes int, prepare func(*intrusion.Env),
) (report.Intrusion, intrusion.Result) {
	started := time.Now()
	rctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	env := intrusion.NewEnv(reader, cache, intrusion.NewThrottle(files, bytes, nil))
	env.Classify(true)
	if prepare != nil {
		prepare(env)
	}
	env.ClassifyChanged(true)
	cpu0 := intrusion.ThreadCPU()
	res := intrusion.Run(rctx, checks, env, budget)
	rep := report.Intrusion{
		StartedAt: started, FinishedAt: time.Now(), Ran: map[string]bool{}, Scopes: intrusion.Scopes(checks),
		Unreadable: res.Unreadable, Unavailable: res.Unavailable, Skipped: res.Skipped, Incomplete: res.Incomplete, Retry: res.Retry,
		Files: res.Files, Bytes: res.Bytes, CPUms: (intrusion.ThreadCPU() - cpu0).Milliseconds(),
		Observations: make([]report.IntrusionObs, len(res.Observations)),
	}
	for _, id := range res.Ran {
		rep.Ran[id] = res.Removal[id]
	}
	for i, o := range res.Observations {
		rep.Observations[i] = report.IntrusionObs{
			Check: o.Check, Key: o.Key, Kind: string(o.Kind), Severity: string(o.Severity), Title: o.Title,
			Detail: o.Detail, Fingerprint: o.Fingerprint, Path: o.Path, Size: o.Size, ModTime: o.ModTime,
			Expected: o.Expected, Reason: o.Reason, Package: o.Package, Inert: o.Inert, Since: o.Since,
			Program: o.Program, Settles: o.Settles,
		}
	}
	return rep, res
}

// HostIntrusionPass contrôle l'hôte (racine root) avec les réglages par défaut du principal :
// débit plafonné, budget de temps, tout élément classé. C'est le passage d'un secondaire.
func HostIntrusionPass(ctx context.Context, root string) report.Intrusion {
	rep, _ := IntrusionPass(ctx, intrusion.LocalReader{Root: root}, intrusion.Stage1(), intrusion.FileCache{},
		defaultIntrusionBudget, defaultIntrusionFilesPerSec, defaultIntrusionBytesPerSec, nil)
	return rep
}

// intrusionPass contrôle une machine et enregistre le passage. Il rend l'alerte du passage
// (ok : il y en a une) et dit si c'était le premier passage de la machine (sa mise en route).
func (c *Collector) intrusionPass(ctx context.Context, cfg intrusionConfig, tg IntrusionTarget) (ev notify.Event, ok, first, retry bool) {
	wctx := context.WithoutCancel(ctx) // on enregistre ce qui a été fait même si l'arrêt est demandé
	seen, err := c.Store.IntrusionRunSeen(wctx, tg.Node)
	first = err == nil && !seen
	started := time.Now()
	cache := intrusion.FileCache{}
	if stamps, err := c.Store.IntrusionFileCache(wctx, tg.Node); err == nil {
		for p, s := range stamps {
			cache[p] = intrusion.FileStamp{Fingerprint: s.Fingerprint, Size: s.Size, ModTime: s.ModTime}
		}
	}
	rep, res := IntrusionPass(ctx, tg.Reader, cfg.checks, cache, cfg.budget, cfg.files, cfg.bytes, func(env *intrusion.Env) {
		// Tant que la référence attend d'être relue, chaque élément est classé (attendu ou à
		// regarder) : cela coûte la lecture de la base de paquets. Ensuite, seuls les fichiers
		// qui ont changé le sont, pour dire d'un écart quel paquet livre le fichier.
		classify, err := c.Store.IntrusionClassify(wctx, tg.Node)
		env.Classify(err == nil && classify)
		env.WaitQuiet(c.scanQuiet)
	})
	rep.StartedAt = started
	fresh, _, err := c.Store.RecordIntrusionPass(wctx, tg.Node, rep, time.Now())
	if err != nil {
		slog.Warn("contrôle d'intrusion : passage non enregistré", "machine", tg.Node, "erreur", err)
	}
	cpu := time.Duration(rep.CPUms) * time.Millisecond
	slog.Info("contrôle d'intrusion", "machine", tg.Node, "contrôles", len(res.Ran), "impossibles", len(res.Unreadable), "indisponibles", len(res.Unavailable),
		"fichiers", res.Files, "octets", res.Bytes, "durée", res.Elapsed.Round(time.Millisecond), "cpu", cpu.Round(time.Millisecond))
	ev, ok = intrusionAlert(cfg, tg.Node, fresh, tg.On)
	return ev, ok, first, res.Retry
}

// scanQuiet attend, avant une lecture coûteuse du passage (journalctl), qu'une analyse en cours
// rende la main, au plus scanQuietMax. Les deux dans le même service plafonné, la lecture, à la
// priorité minimale, n'aurait presque plus de CPU ni de disque.
func (c *Collector) scanQuiet(ctx context.Context) error {
	if !c.scanning.Load() {
		return nil
	}
	clock := intrusion.RealClock()
	deadline := time.Now().Add(scanQuietMax)
	for c.scanning.Load() && time.Now().Before(deadline) {
		if err := clock.Sleep(ctx, scanQuietStep); err != nil {
			return err
		}
	}
	return nil
}

// planRetry : un contrôle n'a pas abouti faute de temps (slow) : le passage est refait dans
// intrusionRetryEvery, au plus intrusionRetryMax fois d'affilée. Un passage qui aboutit remet
// le compte à zéro.
func (c *Collector) planRetry(slow bool) {
	switch {
	case !slow:
		c.intrusionRetries.Store(0)
	case c.intrusionRetries.Add(1) <= intrusionRetryMax:
		c.intrusionRetryAt.Store(time.Now().Add(intrusionRetryEvery).UnixNano())
		slog.Info("contrôle d'intrusion : nouvel essai prévu, un contrôle n'a pas abouti faute de temps", "dans", intrusionRetryEvery)
	default:
		c.intrusionRetries.Store(0) // le passage suivant aura de nouveau ses essais
		slog.Warn("contrôle d'intrusion : un contrôle n'aboutit toujours pas faute de temps, prochain essai au passage suivant")
	}
}

// remoteIntrusionAlerts envoie les alertes des passages reçus des secondaires : le serveur du
// lien les a mises en file, le collecteur est le seul à envoyer les alertes. Les mises en
// route de plusieurs machines partent en un seul message, comme pour les machines locales.
func (c *Collector) remoteIntrusionAlerts(ctx context.Context) {
	qs, err := c.Store.TakeIntrusionAlerts(ctx)
	if err != nil {
		slog.Warn("alertes d'intrusion des secondaires", "erreur", err)
		return
	}
	if len(qs) == 0 {
		return
	}
	cfg := c.intrusionSnapshot()
	var held []notify.Event
	for _, q := range qs {
		ev, ok := intrusionAlert(cfg, q.Node, q.Signals, "") // ses commandes se lancent sur le secondaire
		switch {
		case !ok:
		case q.First:
			held = append(held, ev)
		default:
			c.sendIntrusion(ctx, cfg, ev)
		}
	}
	c.flushIntrusionAlerts(ctx, cfg, held, false)
}

func sevRank(s string) int {
	switch s {
	case "critique":
		return 3
	case "haute":
		return 2
	case "moyenne":
		return 1
	}
	return 0
}

// intrusionAlert : au plus une alerte par machine et par passage, pour ce qui vient de changer
// (règle absolue ou écart à la référence validée) à partir du seuil de gravité. Elle se lit
// seule : la machine (sujet), le changement le plus grave, combien d'autres, et que faire si
// ce n'est pas vous. Un ajout d'origine (gravité basse) et une mise à jour de paquets
// ordinaire (aucun signal) n'en produisent pas.
func intrusionAlert(cfg intrusionConfig, node string, fresh []store.IntrusionSignal, on intrusion.On) (notify.Event, bool) {
	floor := sevRank(cfg.alertMin)
	if floor == 0 {
		floor = sevRank("haute")
	}
	var ss []store.IntrusionSignal
	for _, s := range fresh {
		if sevRank(s.Severity) >= floor {
			ss = append(ss, s)
		}
	}
	if len(ss) == 0 {
		return notify.Event{}, false
	}
	sort.SliceStable(ss, func(i, j int) bool {
		if a, b := sevRank(ss[i].Severity), sevRank(ss[j].Severity); a != b {
			return a > b
		}
		return ss[i].Change == store.ChangeRule && ss[j].Change != store.ChangeRule
	})
	top := ss[0]
	sum := "[" + top.Severity + "] " + alertTitle(top.Title)
	if len(ss) > 1 {
		sum += fmt.Sprintf(" (+%d)", len(ss)-1)
	}
	if act := notMineAction(top, on); act != "" {
		sum = fitSummary(sum + ". Pas vous : " + act)
	}
	most := slices.ContainsFunc(ss, func(s store.IntrusionSignal) bool {
		return sevRank(s.Severity) == sevRank("critique") || (s.Change == "added" && intrusion.TakesOver(s.Check, s.Key))
	})
	return notify.Event{Tag: "INTRUSION", Subject: node, Summary: sum, Link: intrusionLink(cfg), Status: "ouvert", Urgent: top.Severity == "critique", Max: most}, true
}

// alertSummaryMax : la longueur d'un résumé d'alerte (notify.Event.Body le coupe au-delà).
const alertSummaryMax = 160

// fitSummary : un résumé trop long perd d'abord sa dernière parenthèse (la commande, qui est
// sur la page), plutôt que d'être coupé au milieu d'un mot.
func fitSummary(sum string) string {
	if len([]rune(sum)) <= alertSummaryMax {
		return sum
	}
	if i := strings.LastIndex(sum, " ("); i > 0 && len([]rune(sum[:i])) <= alertSummaryMax {
		return sum[:i]
	}
	return sum
}

// alertTitle retire d'un titre l'empreinte d'une clé, illisible dans un message court.
func alertTitle(t string) string {
	if i := strings.Index(t, " (SHA256:"); i > 0 {
		return t[:i]
	}
	return t
}

// notMineAction : le premier geste si le changement n'est pas de l'utilisateur.
func notMineAction(s store.IntrusionSignal, on intrusion.On) string {
	if s.Change == "removed" {
		return "remettez-le tel qu'il était, la page dit comment"
	}
	return on.IfNotMine(s.Check, s.Key, s.Path, s.Program)
}

func intrusionLink(cfg intrusionConfig) string {
	if cfg.notifier == nil || cfg.notifier.Link == "" {
		return ""
	}
	return strings.TrimRight(cfg.notifier.Link, "/") + "/intrusions"
}

func (*Collector) sendIntrusion(ctx context.Context, cfg intrusionConfig, evs ...notify.Event) {
	if cfg.notifier == nil || len(evs) == 0 {
		return
	}
	if err := cfg.notifier.Broadcast(ctx, evs); err != nil {
		slog.Warn("alerte d'intrusion", "erreur", err)
	}
}

// flushIntrusionAlerts envoie les alertes retenues pendant le tour : celle d'une seule machine
// telle quelle, celles de plusieurs machines en un seul message (mise en route du contrôle,
// ou premier tour après une mise à jour d'Argonis), jamais une rafale.
func (c *Collector) flushIntrusionAlerts(ctx context.Context, cfg intrusionConfig, held []notify.Event, updated bool) {
	if len(held) <= 1 {
		c.sendIntrusion(ctx, cfg, held...)
		return
	}
	why := "Contrôle mis en route"
	if updated {
		why = "Après la mise à jour d'Argonis"
	}
	urgent, most := false, false
	parts := make([]string, 0, len(held))
	for _, e := range held {
		urgent = urgent || e.Urgent
		most = most || e.Max
		first, _, _ := strings.Cut(e.Summary, ". Pas vous")
		parts = append(parts, e.Subject+" "+first)
	}
	c.sendIntrusion(ctx, cfg, notify.Event{
		Tag: "INTRUSION", Subject: fmt.Sprintf("%d machines", len(held)), Summary: why + " : " + strings.Join(parts, " ; "),
		Link: intrusionLink(cfg), Status: "ouvert", Urgent: urgent, Max: most,
	})
}
