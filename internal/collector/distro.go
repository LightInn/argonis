package collector

import (
	"context"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/store"
)

// DistroAPI lit les décisions d'une distribution sur ses failles non corrigées (suivi de
// sécurité de Debian, voir intel.DebianTracker).
type DistroAPI interface {
	Statuses(ctx context.Context, ecosystems []string) ([]intel.DistroStatus, error)
}

// DistroMaxAge : le suivi de Debian est relu une fois par jour.
const DistroMaxAge = 24 * time.Hour

// DistroBudget borne le téléchargement et la lecture (variable : les tests la raccourcissent).
var DistroBudget = 5 * time.Minute

// DistroRetry : après un échec, la source n'est plus essayée pendant ce délai.
const DistroRetry = time.Hour

// refreshDistro met à jour les décisions de Debian pour les versions présentes dans
// l'inventaire. Source coupée : les décisions déjà en base sont oubliées. Un échec
// n'interrompt jamais l'analyse : les failles restent simplement rangées sans elles.
func (c *Collector) refreshDistro(ctx context.Context) []string {
	known, err := c.Store.Feeds(ctx)
	if err != nil {
		return []string{err.Error()}
	}
	feed, had := known[store.FeedDebian]
	if c.Distro == nil {
		if !had {
			return nil
		}
		return warnDistro(c.Store.ClearDistroStatus(ctx))
	}
	if time.Now().Before(c.distroRetry) || (time.Since(feed.FetchedAt) < DistroMaxAge && feed.Error == "") {
		return nil
	}
	ecos, err := c.Store.DebianEcosystems(ctx)
	if err != nil || len(ecos) == 0 {
		return warnDistro(err)
	}
	fctx, cancel := context.WithTimeout(ctx, DistroBudget)
	defer cancel()
	sts, ferr := c.Distro.Statuses(fctx, ecos)
	if ferr != nil {
		c.distroRetry = time.Now().Add(DistroRetry)
		_ = c.Store.FeedError(ctx, store.FeedDebian, ferr.Error())
		return warnDistro(ferr)
	}
	return warnDistro(c.Store.ReplaceDistroStatus(ctx, ecos, sts))
}

func warnDistro(err error) []string {
	if err == nil {
		return nil
	}
	return []string{"suivi Debian : " + err.Error()}
}
