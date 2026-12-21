package secondary

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/LightInn/argonis/internal/collector"
	"github.com/LightInn/argonis/internal/intrusion"
	"github.com/LightInn/argonis/internal/link"
	"github.com/LightInn/argonis/internal/report"
)

// IntrusionPlan : le contrôle d'intrusion de cette machine, envoyé au principal qui le range
// et en envoie les alertes. Comme sur le principal : une fois par Every, à l'heure creuse, au
// démarrage s'il n'a jamais tourné, à priorité minimale.
type IntrusionPlan struct {
	Every time.Duration // 0 : coupé (ARGONIS_INTRUSION_INTERVAL=0)
	Hour  int
	// Pass contrôle la machine (collector.IntrusionPass sur l'hôte) ; appelé dans un fil
	// abaissé à la priorité minimale.
	Pass func(ctx context.Context) report.Intrusion
	// LastPath : fichier où garder l'heure du dernier passage, pour ne pas en refaire un à
	// chaque redémarrage du service (vide : en mémoire seulement).
	LastPath string

	busy    atomic.Bool
	last    time.Time
	read    bool
	retryAt time.Time // envoi raté : pas de nouvel essai avant (en mémoire : un redémarrage retente)
}

// IntrusionRetry : l'attente avant de refaire un passage dont l'envoi a échoué (principal
// injoignable), au lieu d'attendre l'heure creuse du lendemain.
var IntrusionRetry = time.Hour

// lastRun : l'heure du dernier passage, lue une fois dans LastPath.
func (p *IntrusionPlan) lastRun() time.Time {
	if !p.read {
		p.read = true
		if b, err := os.ReadFile(p.LastPath); err == nil {
			p.last, _ = time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
		}
	}
	return p.last
}

func (p *IntrusionPlan) setLast(t time.Time) {
	p.last = t
	if p.LastPath != "" {
		if err := os.WriteFile(p.LastPath, []byte(t.UTC().Format(time.RFC3339)+"\n"), 0o600); err != nil {
			slog.Warn("contrôle d'intrusion : heure du passage non gardée", "erreur", err)
		}
	}
}

// intrusionTick lance le passage s'il est dû, sans bloquer la boucle ni en superposer deux.
func (a *Agent) intrusionTick(ctx context.Context) {
	p := a.Intrusion
	if p == nil || p.Pass == nil || p.Every <= 0 || p.busy.Load() {
		return
	}
	now := time.Now()
	if now.Before(p.retryAt) || !collector.IntrusionDue(now, p.lastRun(), p.Every, p.Hour) || !p.busy.CompareAndSwap(false, true) {
		return
	}
	// L'heure n'est gardée qu'une fois le passage remis au principal (sendIntrusion) : un
	// redémarrage pendant le passage, ou un envoi raté, le laisse dû.
	go func() {
		defer p.busy.Store(false)
		defer func() {
			if r := recover(); r != nil {
				slog.Error("contrôle d'intrusion interrompu", "erreur", r)
			}
		}()
		if a.sendIntrusion(ctx) {
			p.setLast(now)
		} else {
			p.retryAt = time.Now().Add(IntrusionRetry)
		}
	}()
}

// sendIntrusion contrôle la machine et envoie le passage au principal. Il dit si le passage
// est réglé : envoyé, ou refusé pour de bon par un principal qui ne les reçoit pas.
func (a *Agent) sendIntrusion(ctx context.Context) bool {
	release := intrusion.LowPriority()
	defer release()
	rep := a.Intrusion.Pass(ctx)
	if ctx.Err() != nil { // service arrêté pendant le passage : incomplet, refait au démarrage
		slog.Info("contrôle d'intrusion interrompu par l'arrêt du service, refait au démarrage")
		return false
	}
	rep.Version = a.Version
	err := a.Client.SendIntrusion(context.WithoutCancel(ctx), rep)
	switch {
	case errors.Is(err, link.ErrNoIntrusion):
		slog.Info("contrôle d'intrusion gardé sur la machine", "raison", err)
	case err != nil:
		if ctx.Err() == nil {
			slog.Warn("contrôle d'intrusion non envoyé au principal, nouvel essai plus tard", "erreur", err, "dans", IntrusionRetry)
		}
		return false
	default:
		slog.Info("contrôle d'intrusion envoyé", "contrôles", len(rep.Ran), "impossibles", len(rep.Unreadable), "observations", len(rep.Observations),
			"fichiers", rep.Files, "cpu_ms", rep.CPUms)
	}
	return true
}
