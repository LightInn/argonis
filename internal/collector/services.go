package collector

import (
	"cmp"
	"context"
	"errors"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/store"
)

// EOLAPI lit les fins de support des produits (endoflife.date, voir intel.EOL).
type EOLAPI interface {
	Cycles(ctx context.Context, product string) ([]intel.EOLCycle, error)
}

// EOLMaxAge : les fins de support et dernières versions changent au plus quelques fois par
// semaine ; une lecture par jour suffit.
const EOLMaxAge = 24 * time.Hour

// EOLBudget borne la lecture de tous les produits d'un tour : derrière un pare-feu qui ignore
// les paquets sortants, un tour n'attend jamais plus (variable : les tests la raccourcissent).
var EOLBudget = 30 * time.Second

// EOLRetry : après un échec, la source n'est plus essayée pendant ce délai.
const EOLRetry = time.Hour

// refreshEOL met à jour les fins de support des services présents sur les machines : une fois
// par jour, ou tout de suite pour un produit nouvellement vu. Source coupée : les données déjà
// en base sont oubliées, et aucun geste de fin de support n'apparaît. Un échec n'interrompt
// jamais l'analyse : les gestes de fin de support attendent simplement.
func (c *Collector) refreshEOL(ctx context.Context) []string {
	known, err := c.Store.Feeds(ctx)
	if err != nil {
		return []string{err.Error()}
	}
	feed, had := known[store.FeedEOL]
	if c.EOL == nil {
		if !had {
			return nil
		}
		return warnIf(c.Store.ClearEOL(ctx))
	}
	if time.Now().Before(c.eolRetry) {
		return nil
	}
	products, missing, err := c.Store.ServiceProducts(ctx)
	if err != nil {
		return warnIf(err)
	}
	// Les systèmes des machines et des images (Debian, Ubuntu, Alpine) : leur fin de support.
	distros, dmissing, err := c.Store.DistroProducts(ctx)
	if err != nil {
		return warnIf(err)
	}
	products, missing = append(products, distros...), missing || dmissing
	if len(products) == 0 {
		return nil
	}
	if !missing && time.Since(feed.FetchedAt) < EOLMaxAge && feed.Error == "" {
		return nil
	}
	got, ferr := c.fetchEOL(ctx, products)
	if len(got) > 0 {
		if err := c.Store.ReplaceEOL(ctx, got); err != nil {
			return warnIf(err)
		}
	}
	if ferr != nil {
		c.eolRetry = time.Now().Add(EOLRetry)
		_ = c.Store.FeedError(ctx, store.FeedEOL, ferr.Error())
	}
	return warnIf(ferr)
}

// fetchEOL lit les branches de chaque produit, toutes dans le même délai ; un produit en échec
// n'empêche pas les autres (la première erreur est rendue).
func (c *Collector) fetchEOL(ctx context.Context, products []string) (map[string][]store.EOLCycle, error) {
	ctx, cancel := context.WithTimeout(ctx, EOLBudget)
	defer cancel()
	got := map[string][]store.EOLCycle{}
	var firstErr error
	for _, p := range products {
		cs, err := c.EOL.Cycles(ctx, p)
		if err == nil && len(cs) == 0 {
			err = errors.New("endoflife.date " + p + " : aucune branche") // sinon redemandé à chaque tour
		}
		if err != nil {
			firstErr = cmp.Or(firstErr, err)
			continue
		}
		for _, x := range cs {
			got[p] = append(got[p], store.EOLCycle{Cycle: x.Cycle, EOL: x.EOL, Ended: x.Ended, Latest: x.Latest, Extended: x.Extended})
		}
	}
	return got, firstErr
}

func warnIf(err error) []string {
	if err == nil {
		return nil
	}
	return []string{"fins de support : " + err.Error()}
}
