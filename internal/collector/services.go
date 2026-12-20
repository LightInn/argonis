package collector

import (
	"cmp"
	"context"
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

// refreshEOL met à jour les fins de support des services présents sur les machines. Source
// coupée : les données déjà en base sont oubliées, et aucun geste de fin de support n'apparaît.
// Un échec n'interrompt jamais l'analyse : les gestes de fin de support attendent simplement.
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
	if time.Since(feed.FetchedAt) < EOLMaxAge && feed.Error == "" {
		return nil
	}
	products, err := c.Store.ServiceProducts(ctx)
	if err != nil || len(products) == 0 {
		return warnIf(err)
	}
	got, ferr := c.fetchEOL(ctx, products)
	if len(got) > 0 {
		if err := c.Store.ReplaceEOL(ctx, got); err != nil {
			return warnIf(err)
		}
	}
	if ferr != nil {
		_ = c.Store.FeedError(ctx, store.FeedEOL, ferr.Error())
	}
	return warnIf(ferr)
}

// fetchEOL lit les branches de chaque produit ; un produit en échec n'empêche pas les autres
// (la première erreur est rendue).
func (c *Collector) fetchEOL(ctx context.Context, products []string) (map[string][]store.EOLCycle, error) {
	got := map[string][]store.EOLCycle{}
	var firstErr error
	for _, p := range products {
		cs, err := c.EOL.Cycles(ctx, p)
		if err != nil {
			firstErr = cmp.Or(firstErr, err)
			continue
		}
		for _, x := range cs {
			got[p] = append(got[p], store.EOLCycle{Cycle: x.Cycle, EOL: x.EOL, Ended: x.Ended, Latest: x.Latest})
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
