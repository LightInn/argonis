package collector

import (
	"context"
	"sync"
	"time"
)

// Étapes d'une analyse, dans l'ordre, pour l'affichage de la progression.
const (
	PhaseCoolify = "coolify"
	PhaseHost    = "host"
	PhaseImages  = "images"
	PhaseOSV     = "osv"
	PhaseVulns   = "vulns"
	PhaseLink    = "link"
	PhaseIntel   = "intel"
)

// ProgressFunc reçoit l'étape en cours ; total vaut 0 quand l'étape n'a pas de compteur.
type ProgressFunc func(phase, detail string, done, total int)

type progressKey struct{}

// WithProgress rattache un rapporteur de progression au contexte.
func WithProgress(ctx context.Context, f ProgressFunc) context.Context {
	return context.WithValue(ctx, progressKey{}, f)
}

// progress signale l'avancement ; sans rapporteur, ne fait rien.
func progress(ctx context.Context, phase, detail string, done, total int) {
	if f, ok := ctx.Value(progressKey{}).(ProgressFunc); ok {
		f(phase, detail, done, total)
	}
}

// throttled limite les écritures en base : une mise à jour au plus toutes les 500 ms,
// sauf au changement d'étape ou en fin de compteur.
func throttled(f ProgressFunc) ProgressFunc {
	var mu sync.Mutex // les téléchargements en parallèle signalent leur avancement
	var lastPhase string
	var last time.Time
	return func(phase, detail string, done, total int) {
		mu.Lock()
		defer mu.Unlock()
		now := time.Now()
		if phase == lastPhase && !(total > 0 && done >= total) && now.Sub(last) < 500*time.Millisecond {
			return
		}
		lastPhase, last = phase, now
		f(phase, detail, done, total)
	}
}
