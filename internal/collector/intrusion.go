package collector

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/ingest"
	"github.com/LightInn/argonis/internal/intrusion"
	"github.com/LightInn/argonis/internal/notify"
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
)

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
}

func (c *Collector) intrusionSnapshot() intrusionConfig {
	cfg := intrusionConfig{
		sources: append([]MachineSource(nil), c.Sources...), notifier: c.Notifier, alertMin: c.IntrusionAlertMin,
		hostRoot: c.HostRoot, local: c.IntrusionLocal, checks: c.IntrusionChecks, budget: c.IntrusionBudget, pause: c.IntrusionPause,
		files: c.IntrusionRate.FilesPerSec, bytes: c.IntrusionRate.BytesPerSec, node: c.NodeName(),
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
	if c.intrusionBusy.Load() {
		if req != "" { // la demande attendra la fin du passage en cours
			_ = c.Store.SetMeta(ctx, store.MetaIntrusionRequest, req)
		}
		return
	}
	last, _ := c.Store.Meta(ctx, store.MetaIntrusionLast)
	now := time.Now()
	if req == "" && !intrusionDue(now, store.ParseTime(last), c.IntrusionEvery, c.IntrusionHour) {
		return
	}
	if !c.intrusionBusy.CompareAndSwap(false, true) {
		return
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
	pause := cfg.pause
	for i, tg := range targets {
		if ctx.Err() != nil {
			return
		}
		if i > 0 && pause > 0 {
			if err := intrusion.RealClock().Sleep(ctx, pause); err != nil {
				return
			}
		}
		c.intrusionPass(ctx, cfg, tg)
	}
}

func (c *Collector) intrusionPass(ctx context.Context, cfg intrusionConfig, tg IntrusionTarget) {
	wctx := context.WithoutCancel(ctx) // on enregistre ce qui a été fait même si l'arrêt est demandé
	started := time.Now()
	cache := intrusion.FileCache{}
	if stamps, err := c.Store.IntrusionFileCache(wctx, tg.Node); err == nil {
		for p, s := range stamps {
			cache[p] = intrusion.FileStamp{Fingerprint: s.Fingerprint, Size: s.Size, ModTime: s.ModTime}
		}
	}
	// Le budget borne aussi les lectures en cours (attentes du limiteur, requêtes à l'agent Incus) :
	// une lecture qui ne revient pas ne fige pas le passage au-delà du temps alloué.
	rctx, cancel := context.WithTimeout(ctx, cfg.budget)
	defer cancel()
	env := intrusion.NewEnv(tg.Reader, cache, intrusion.NewThrottle(cfg.files, cfg.bytes, nil))
	// Tant que la référence attend d'être relue, chaque élément est classé (attendu ou à
	// regarder) : cela coûte la lecture de la base de paquets. Ensuite, seuls les fichiers qui
	// ont changé le sont, pour dire d'un écart quel paquet livre le fichier.
	if classify, err := c.Store.IntrusionClassify(wctx, tg.Node); err == nil {
		env.Classify(classify)
	}
	env.ClassifyChanged(true)
	cpu0 := intrusion.ThreadCPU()
	res := intrusion.Run(rctx, cfg.checks, env, cfg.budget)
	cpu := intrusion.ThreadCPU() - cpu0

	run := store.IntrusionRun{
		Node: tg.Node, StartedAt: started, FinishedAt: time.Now(), OK: len(res.Ran) > 0,
		Incomplete: res.Incomplete, Unreadable: res.Unreadable, Unavailable: res.Unavailable, Skipped: res.Skipped,
		Files: res.Files, Bytes: res.Bytes, CPUms: cpu.Milliseconds(),
	}
	var fresh []store.IntrusionSignal
	switch {
	case len(res.Ran) > 0:
		obs := make([]store.IntrusionObs, len(res.Observations))
		for i, o := range res.Observations {
			obs[i] = store.IntrusionObs{
				Check: o.Check, Key: o.Key, Kind: string(o.Kind), Severity: string(o.Severity), Title: o.Title,
				Detail: o.Detail, Fingerprint: o.Fingerprint, Path: o.Path, Size: o.Size, ModTime: o.ModTime,
				Expected: o.Expected, Reason: o.Reason, Package: o.Package,
			}
		}
		ran := map[string]bool{}
		for _, id := range res.Ran {
			ran[id] = res.Removal[id]
		}
		var err error
		if fresh, err = c.Store.RecordIntrusion(wctx, tg.Node, ran, obs, time.Now()); err != nil {
			run.OK, run.Message = false, "enregistrement impossible : "+err.Error()
		} else if n := len(res.Unreadable); n > 0 {
			run.Message = fmt.Sprintf("%d contrôle(s) impossible(s)", n)
		}
	case len(res.Skipped) > 0:
		run.Message = "passage interrompu avant le premier contrôle"
	default:
		run.Message = "aucun contrôle n'a pu s'exécuter : machine injoignable ?"
	}
	if err := c.Store.SaveIntrusionRun(wctx, run); err != nil {
		slog.Warn("contrôle d'intrusion : passage non enregistré", "machine", tg.Node, "erreur", err)
	}
	slog.Info("contrôle d'intrusion", "machine", tg.Node, "contrôles", len(res.Ran), "impossibles", len(res.Unreadable), "indisponibles", len(res.Unavailable),
		"fichiers", res.Files, "octets", res.Bytes, "durée", res.Elapsed.Round(time.Millisecond), "cpu", cpu.Round(time.Millisecond))
	c.alertIntrusion(wctx, cfg, fresh)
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

// alertIntrusion envoie au plus une alerte par machine, et seulement pour une règle absolue
// (toujours anormale) d'une gravité suffisante : c'est la seule chose dont on soit sûr que ce
// n'est pas un faux positif. Un écart à la référence (nouveau port, tâche planifiée, clé SSH,
// fichier modifié) est souvent légitime : il reste au dashboard, sans message.
func (*Collector) alertIntrusion(ctx context.Context, cfg intrusionConfig, fresh []store.IntrusionSignal) {
	if cfg.notifier == nil || len(fresh) == 0 {
		return
	}
	floor := sevRank(cfg.alertMin)
	if floor == 0 {
		floor = sevRank("haute")
	}
	link := ""
	if cfg.notifier.Link != "" {
		link = strings.TrimRight(cfg.notifier.Link, "/") + "/intrusions"
	}
	var order []string
	byNode := map[string][]store.IntrusionSignal{}
	for _, s := range fresh {
		if s.Change != "rule" || sevRank(s.Severity) < floor {
			continue
		}
		if _, ok := byNode[s.Node]; !ok {
			order = append(order, s.Node)
		}
		byNode[s.Node] = append(byNode[s.Node], s)
	}
	var evs []notify.Event
	for _, node := range order {
		ss := byNode[node]
		sort.SliceStable(ss, func(i, j int) bool { return sevRank(ss[i].Severity) > sevRank(ss[j].Severity) })
		sum := "[" + ss[0].Severity + "] " + ss[0].Title
		if len(ss) > 1 {
			sum += fmt.Sprintf(" (+%d)", len(ss)-1)
		}
		evs = append(evs, notify.Event{Tag: "INTRUSION", Subject: node, Summary: sum, Link: link, Status: "ouvert", Urgent: ss[0].Severity == "critique"})
	}
	if err := cfg.notifier.Broadcast(ctx, evs); err != nil {
		slog.Warn("alerte d'intrusion", "erreur", err)
	}
}
