package intrusion

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Result est le bilan d'un passage sur une machine.
type Result struct {
	Observations []Observation
	Ran          []string          // contrôles terminés
	Removal      map[string]bool   // pour chacun : la disparition d'une clé compte-t-elle ?
	Unreadable   map[string]string // contrôles impossibles et leur motif
	Unavailable  map[string]string // contrôles indisponibles sur cette machine et leur motif
	Skipped      []string          // contrôles non lancés (budget épuisé ou arrêt)
	Incomplete   bool
	// Retry : un contrôle n'a pas abouti pour une cause passagère (ErrSlow) : le passage est à
	// refaire bientôt.
	Retry        bool
	Files, Bytes int64
	Elapsed      time.Duration
}

// Run exécute les contrôles l'un après l'autre. Au-delà du budget de temps, ou si le contexte
// est annulé, les contrôles restants sont sautés et le passage est marqué incomplet. Un contrôle
// en erreur ou qui panique est « impossible » : ses observations sont ignorées.
func Run(ctx context.Context, checks []Check, e *Env, budget time.Duration) Result {
	clock := e.Clock()
	start := clock.Now()
	res := Result{Removal: map[string]bool{}, Unreadable: map[string]string{}, Unavailable: map[string]string{}}
	for _, c := range checks {
		if ctx.Err() != nil || (budget > 0 && clock.Now().Sub(start) >= budget) {
			res.Skipped = append(res.Skipped, c.ID)
			res.Incomplete = true
			continue
		}
		obs, err := runOne(ctx, c, e)
		switch {
		case err != nil && ctx.Err() != nil:
			res.Skipped = append(res.Skipped, c.ID)
			res.Incomplete = true
		case errors.Is(err, ErrUnavailable):
			res.Unavailable[c.ID] = Reason(err)
		case err != nil:
			res.Unreadable[c.ID] = Reason(err)
			res.Retry = res.Retry || errors.Is(err, ErrSlow)
		default:
			res.Ran = append(res.Ran, c.ID)
			res.Removal[c.ID] = c.Removal
			res.Observations = append(res.Observations, obs...)
		}
	}
	res.Files, res.Bytes = e.Counters()
	res.Elapsed = clock.Now().Sub(start)
	return res
}

// sentinels : textes des erreurs de catégorie, qui n'apprennent rien à qui lit le motif.
var sentinels = []error{ErrUnreadable, ErrUnavailable, ErrUnsupported, ErrSlow}

// Reason rend le motif d'un contrôle en une ligne lisible : sans les catégories répétées
// (« : contrôle impossible »), sans retour à la ligne.
func Reason(err error) string {
	s := err.Error()
	for _, e := range sentinels {
		s = strings.ReplaceAll(s, " : "+e.Error(), "")
	}
	s = strings.Join(strings.Fields(s), " ")
	return trunc(s, 240)
}

func runOne(ctx context.Context, c Check, e *Env) (obs []Observation, err error) {
	defer func() {
		if r := recover(); r != nil {
			obs, err = nil, fmt.Errorf("le contrôle a planté : %v", r)
		}
	}()
	return c.Run(ctx, e)
}
