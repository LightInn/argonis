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

	busy atomic.Bool
	last time.Time
	read bool
}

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
	if !collector.IntrusionDue(now, p.lastRun(), p.Every, p.Hour) || !p.busy.CompareAndSwap(false, true) {
		return
	}
	p.setLast(now)
	go func() {
		defer p.busy.Store(false)
		defer func() {
			if r := recover(); r != nil {
				slog.Error("contrôle d'intrusion interrompu", "erreur", r)
			}
		}()
		a.sendIntrusion(ctx)
	}()
}

// sendIntrusion contrôle la machine et envoie le passage au principal.
func (a *Agent) sendIntrusion(ctx context.Context) {
	release := intrusion.LowPriority()
	defer release()
	rep := a.Intrusion.Pass(ctx)
	rep.Version = a.Version
	err := a.Client.SendIntrusion(context.WithoutCancel(ctx), rep)
	switch {
	case errors.Is(err, link.ErrNoIntrusion):
		slog.Info("contrôle d'intrusion gardé sur la machine", "raison", err)
	case err != nil:
		slog.Warn("contrôle d'intrusion non envoyé au principal", "erreur", err)
	default:
		slog.Info("contrôle d'intrusion envoyé", "contrôles", len(rep.Ran), "impossibles", len(rep.Unreadable), "observations", len(rep.Observations),
			"fichiers", rep.Files, "cpu_ms", rep.CPUms)
	}
}
