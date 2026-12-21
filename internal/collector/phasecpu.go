package collector

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// phaseClock compte le CPU du processus passé dans chaque étape d'une analyse, pour le
// journal : sur un vrai serveur, c'est ce qui dit où part le temps sans profileur. Le CPU est
// celui de tout le processus (les autres boucles du collecteur comprises, négligeables).
type phaseClock struct {
	mu    sync.Mutex
	phase string
	at    time.Duration
	cpu   map[string]time.Duration
	order []string
}

func newPhaseClock() *phaseClock {
	return &phaseClock{phase: "début", at: processCPU(), cpu: map[string]time.Duration{}}
}

// wrap note les changements d'étape avant de passer la progression à f.
func (p *phaseClock) wrap(f ProgressFunc) ProgressFunc {
	return func(phase, detail string, done, total int) {
		p.enter(phase)
		f(phase, detail, done, total)
	}
}

func (p *phaseClock) enter(phase string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if phase == p.phase {
		return
	}
	now := processCPU()
	if _, seen := p.cpu[p.phase]; !seen {
		p.order = append(p.order, p.phase)
	}
	p.cpu[p.phase] += now - p.at
	p.phase, p.at = phase, now
}

// summary clôt l'étape en cours et rend « début 0,01 s, osv 0,30 s… » (total compris).
func (p *phaseClock) summary() string {
	p.enter("fin")
	p.mu.Lock()
	defer p.mu.Unlock()
	var b strings.Builder
	var total time.Duration
	for _, ph := range p.order {
		total += p.cpu[ph]
		fmt.Fprintf(&b, "%s %.2f s, ", ph, p.cpu[ph].Seconds())
	}
	fmt.Fprintf(&b, "total %.2f s", total.Seconds())
	return strings.ReplaceAll(b.String(), ".", ",")
}
