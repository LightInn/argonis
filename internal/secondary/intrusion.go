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
	// LastPath : fichier où garder l'heure du dernier passage et la version d'Argonis qui l'a
	// fait, pour ne pas en refaire un à chaque redémarrage du service (vide : en mémoire
	// seulement).
	LastPath string

	busy    atomic.Bool
	last    time.Time
	lastVer string // version du dernier passage ("" : inconnue, fichier d'avant v0.20.1)
	read    bool
	redone  bool      // le passage d'après une mise à jour est lancé (une fois par démarrage)
	retryAt time.Time // passage non réglé : pas de nouvel essai avant (en mémoire : un redémarrage retente)
	fails   int       // passages non réglés d'affilée, pour espacer les essais
	soonAt  time.Time // passage réglé, mais un contrôle n'a pas abouti faute de temps : à refaire à cette heure
	soon    int       // essais de ce genre d'affilée (au plus IntrusionSoonMax)
}

// IntrusionSoon : l'attente avant de refaire un passage dont un contrôle n'a pas abouti pour une
// cause passagère (journal lu trop lentement, machine chargée), au plus IntrusionSoonMax fois
// d'affilée ; ensuite, le passage du lendemain. Comme sur le principal.
var IntrusionSoon = 15 * time.Minute

// IntrusionSoonMax : nouveaux essais d'affilée au plus après un contrôle lu trop lentement.
const IntrusionSoonMax = 3

// IntrusionRetry : l'attente avant de refaire un passage qui n'a pas abouti (principal
// injoignable, passage en panique), au lieu d'attendre l'heure creuse du lendemain. Elle double
// à chaque échec, jusqu'à 16 fois (16 h). Le passage est refait en entier, pas renvoyé tel quel :
// le principal date un passage à sa réception, un passage gardé des heures y paraîtrait frais.
var IntrusionRetry = time.Hour

// retryDelay : l'attente avant le prochain essai, selon les échecs d'affilée.
func (p *IntrusionPlan) retryDelay() time.Duration {
	return IntrusionRetry << min(p.fails, 4)
}

// lastRun : l'heure du dernier passage, lue une fois dans LastPath (« heure version »).
func (p *IntrusionPlan) lastRun() time.Time {
	if p.read {
		return p.last
	}
	p.read = true
	b, _ := os.ReadFile(p.LastPath)
	f := append(strings.Fields(string(b)), "", "") // le fichier d'avant v0.20.1 n'a que l'heure
	p.last, _ = time.Parse(time.RFC3339, f[0])
	p.lastVer = f[1]
	return p.last
}

// redoAfterUpdate dit si le dernier passage vient d'une autre version d'Argonis : un contrôle
// qu'elle ne savait pas faire (« impossible ») se refait alors au démarrage, sans attendre
// l'heure creuse du lendemain. Une fois par démarrage : ni boucle si le contrôle reste
// impossible, ni passage refait par un redémarrage dans la même version.
func (p *IntrusionPlan) redoAfterUpdate(version string) bool {
	last := p.lastRun()
	return !p.redone && version != "" && !last.IsZero() && p.lastVer != version
}

func (p *IntrusionPlan) setLast(t time.Time, version string) {
	p.last, p.lastVer = t, version
	if p.LastPath != "" {
		line := t.UTC().Format(time.RFC3339)
		if version != "" && !strings.ContainsAny(version, " \t\n") {
			line += " " + version
		}
		if err := os.WriteFile(p.LastPath, []byte(line+"\n"), 0o600); err != nil {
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
	if now.Before(p.retryAt) {
		return
	}
	redo := p.redoAfterUpdate(a.Version)
	soon := !p.soonAt.IsZero() && !now.Before(p.soonAt)
	if !redo && !soon && !collector.IntrusionDue(now, p.lastRun(), p.Every, p.Hour) || !p.busy.CompareAndSwap(false, true) {
		return
	}
	p.soonAt = time.Time{}
	if redo {
		p.redone = true
		slog.Info("contrôle d'intrusion refait après la mise à jour d'Argonis", "version", a.Version)
	}
	// L'heure n'est gardée qu'une fois le passage remis au principal (sendIntrusion) : un
	// redémarrage pendant le passage le laisse dû. Le prochain essai est posé avant le passage,
	// pour qu'un envoi raté ou une panique ne le relance pas à chaque tour de la boucle.
	p.retryAt = now.Add(p.retryDelay())
	go func() {
		settled, slow := false, false
		defer p.busy.Store(false)
		defer func() {
			if r := recover(); r != nil {
				slog.Error("contrôle d'intrusion interrompu", "erreur", r)
			}
			if settled {
				p.fails = 0
				p.setLast(now, a.Version)
				p.planSoon(slow)
			} else {
				p.fails++
			}
		}()
		settled, slow = a.sendIntrusion(ctx)
	}()
}

// planSoon : un contrôle du passage réglé n'a pas abouti faute de temps (slow) : le passage
// est refait dans IntrusionSoon, au plus IntrusionSoonMax fois d'affilée.
func (p *IntrusionPlan) planSoon(slow bool) {
	switch {
	case !slow:
		p.soon = 0
	case p.soon < IntrusionSoonMax:
		p.soon++
		p.soonAt = time.Now().Add(IntrusionSoon)
		p.retryAt = p.soonAt
		slog.Info("contrôle d'intrusion : nouvel essai prévu, un contrôle n'a pas abouti faute de temps", "dans", IntrusionSoon)
	default:
		p.soon = 0 // le passage du lendemain aura de nouveau ses essais
		slog.Warn("contrôle d'intrusion : un contrôle n'aboutit toujours pas faute de temps, prochain essai au passage suivant")
	}
}

// sendIntrusion contrôle la machine et envoie le passage au principal. Il dit si le passage
// est réglé : envoyé, ou refusé pour de bon par un principal qui ne les reçoit pas ; et si un
// contrôle est à refaire bientôt (slow).
func (a *Agent) sendIntrusion(ctx context.Context) (settled, slow bool) {
	release := intrusion.LowPriority()
	defer release()
	rep := a.Intrusion.Pass(ctx)
	if ctx.Err() != nil { // service arrêté pendant le passage : incomplet, refait au démarrage
		slog.Info("contrôle d'intrusion interrompu par l'arrêt du service, refait au démarrage")
		return false, false
	}
	rep.Version = a.Version
	err := a.Client.SendIntrusion(context.WithoutCancel(ctx), rep)
	switch {
	case errors.Is(err, link.ErrNoIntrusion):
		slog.Info("contrôle d'intrusion gardé sur la machine", "raison", err)
	case err != nil:
		if ctx.Err() == nil {
			slog.Warn("contrôle d'intrusion non envoyé au principal, nouvel essai plus tard", "erreur", err, "dans", a.Intrusion.retryDelay())
		}
		return false, false
	default:
		slog.Info("contrôle d'intrusion envoyé", "contrôles", len(rep.Ran), "impossibles", len(rep.Unreadable), "observations", len(rep.Observations),
			"fichiers", rep.Files, "cpu_ms", rep.CPUms)
	}
	return true, rep.Retry
}
