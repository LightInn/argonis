package collector

import (
	"context"
	"fmt"
	"log/slog"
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

// intrusionDue décide si un passage planifié doit démarrer. Au-delà de 24 h d'intervalle on
// attend l'heure creuse (avec 2 h de tolérance sur l'intervalle, pour ne pas dériver) ; si le
// passage a été manqué (machine éteinte), il se rattrape à 1,5 fois l'intervalle quelle que
// soit l'heure.
func intrusionDue(now, last time.Time, every time.Duration, hour int) bool {
	if every <= 0 {
		return false
	}
	if last.IsZero() {
		return true
	}
	elapsed := now.Sub(last)
	if elapsed >= every+every/2 {
		return true
	}
	if every < 24*time.Hour {
		return elapsed >= every
	}
	return elapsed >= every-2*time.Hour && now.Hour() >= hour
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
	go func() {
		defer c.intrusionBusy.Store(false)
		defer func() {
			if r := recover(); r != nil {
				slog.Error("contrôle d'intrusion interrompu", "erreur", r)
			}
		}()
		c.runIntrusion(ctx)
	}()
}

// intrusionTargets : l'hôte local (hors d'un cluster Kubernetes, où l'on ne lirait que le
// conteneur du collecteur), puis les machines des sources qui savent se laisser lire.
func (c *Collector) intrusionTargets(ctx context.Context) ([]IntrusionTarget, []string) {
	var out []IntrusionTarget
	var warns []string
	host := c.NodeName()
	if c.IntrusionLocal && ingest.ValidNodeName(host) {
		out = append(out, IntrusionTarget{Node: host, Reader: intrusion.LocalReader{Root: c.HostRoot}})
	}
	for _, s := range c.Sources {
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
func (c *Collector) runIntrusion(ctx context.Context) {
	release := intrusion.LowPriority()
	defer release()
	targets, warns := c.intrusionTargets(ctx)
	for _, w := range warns {
		slog.Warn("contrôle d'intrusion", "avertissement", w)
	}
	pause := c.IntrusionPause
	if pause == 0 {
		pause = defaultIntrusionPause
	}
	for i, tg := range targets {
		if ctx.Err() != nil {
			return
		}
		if i > 0 && pause > 0 {
			if err := intrusion.RealClock().Sleep(ctx, pause); err != nil {
				return
			}
		}
		c.intrusionPass(ctx, tg)
	}
}

func (c *Collector) intrusionPass(ctx context.Context, tg IntrusionTarget) {
	wctx := context.WithoutCancel(ctx) // on enregistre ce qui a été fait même si l'arrêt est demandé
	started := time.Now()
	cache := intrusion.FileCache{}
	if stamps, err := c.Store.IntrusionFileCache(wctx, tg.Node); err == nil {
		for p, s := range stamps {
			cache[p] = intrusion.FileStamp{Fingerprint: s.Fingerprint, Size: s.Size, ModTime: s.ModTime}
		}
	}
	files, bytes := c.IntrusionRate.FilesPerSec, c.IntrusionRate.BytesPerSec
	if files == 0 && bytes == 0 {
		files, bytes = defaultIntrusionFilesPerSec, defaultIntrusionBytesPerSec
	}
	checks := c.IntrusionChecks
	if checks == nil {
		checks = intrusion.Stage1()
	}
	budget := c.IntrusionBudget
	if budget == 0 {
		budget = defaultIntrusionBudget
	}
	env := intrusion.NewEnv(tg.Reader, cache, intrusion.NewThrottle(files, bytes, nil))
	cpu0 := intrusion.ThreadCPU()
	res := intrusion.Run(ctx, checks, env, budget)
	cpu := intrusion.ThreadCPU() - cpu0

	run := store.IntrusionRun{Node: tg.Node, StartedAt: started, FinishedAt: time.Now(), OK: len(res.Ran) > 0,
		Incomplete: res.Incomplete, Unreadable: res.Unreadable, Skipped: res.Skipped,
		Files: res.Files, Bytes: res.Bytes, CPUms: cpu.Milliseconds()}
	var fresh []store.IntrusionSignal
	switch {
	case len(res.Ran) > 0:
		obs := make([]store.IntrusionObs, len(res.Observations))
		for i, o := range res.Observations {
			obs[i] = store.IntrusionObs{Check: o.Check, Key: o.Key, Kind: string(o.Kind), Severity: string(o.Severity), Title: o.Title,
				Detail: o.Detail, Fingerprint: o.Fingerprint, Path: o.Path, Size: o.Size, ModTime: o.ModTime}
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
	slog.Info("contrôle d'intrusion", "machine", tg.Node, "contrôles", len(res.Ran), "impossibles", len(res.Unreadable),
		"fichiers", res.Files, "octets", res.Bytes, "durée", res.Elapsed.Round(time.Millisecond), "cpu", cpu.Round(time.Millisecond))
	c.alertIntrusion(wctx, fresh)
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

// alertIntrusion envoie une alerte par signal nouveau d'une gravité suffisante.
func (c *Collector) alertIntrusion(ctx context.Context, fresh []store.IntrusionSignal) {
	if c.Notifier == nil || len(fresh) == 0 {
		return
	}
	min := sevRank(c.IntrusionAlertMin)
	if min == 0 {
		min = sevRank("haute")
	}
	link := ""
	if c.Notifier.Link != "" {
		link = strings.TrimRight(c.Notifier.Link, "/") + "/intrusions"
	}
	var evs []notify.Event
	for _, s := range fresh {
		if sevRank(s.Severity) >= min {
			evs = append(evs, notify.Event{Tag: "INTRUSION", Subject: s.Node, Summary: "[" + s.Severity + "] " + s.Title,
				Link: link, Status: "ouvert", Urgent: s.Severity == "critique"})
		}
	}
	if err := c.Notifier.Broadcast(ctx, evs); err != nil {
		slog.Warn("alerte d'intrusion", "erreur", err)
	}
}
