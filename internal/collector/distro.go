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

// UbuntuAPI lit la décision d'Ubuntu sur une CVE (voir intel.UbuntuTracker).
type UbuntuAPI interface {
	Status(ctx context.Context, cve string, ecosystems []string) ([]intel.DistroStatus, error)
}

// Lecture bornée du suivi d'Ubuntu : une fiche par CVE sans correctif, relue au plus une fois
// par UbuntuMaxAge, au plus UbuntuPerRound fiches par tour, espacées de UbuntuSpacing (le
// site d'Ubuntu n'est jamais sollicité en rafale). Le reste attend le tour suivant.
const (
	UbuntuMaxAge   = 7 * 24 * time.Hour
	UbuntuPerRound = 200
)

// UbuntuSpacing : délai entre deux fiches (variable : les tests le suppriment).
var UbuntuSpacing = 250 * time.Millisecond

// refreshUbuntu lit les décisions d'Ubuntu pour les CVE sans correctif des paquets Ubuntu.
// Source coupée : les décisions déjà en base sont oubliées. Une erreur arrête le tour (les
// fiches lues sont gardées) et la source attend DistroRetry.
func (c *Collector) refreshUbuntu(ctx context.Context) []string {
	if c.Ubuntu == nil {
		known, err := c.Store.Feeds(ctx)
		if err != nil {
			return []string{err.Error()}
		}
		if _, had := known[store.FeedUbuntu]; !had {
			return nil
		}
		return warnUbuntu(c.Store.ClearUbuntuStatus(ctx))
	}
	if time.Now().Before(c.ubuntuRetry) {
		return nil
	}
	ecos, err := c.Store.UbuntuEcosystems(ctx)
	if err != nil || len(ecos) == 0 {
		return warnUbuntu(err)
	}
	cves, err := c.Store.UbuntuToCheck(ctx, time.Now().Add(-UbuntuMaxAge), UbuntuPerRound)
	if err != nil || len(cves) == 0 {
		return warnUbuntu(err)
	}
	if err := c.readUbuntu(ctx, cves, ecos); err != nil {
		return warnUbuntu(err)
	}
	return warnUbuntu(c.Store.UbuntuDone(ctx))
}

// readUbuntu lit les fiches une à une, dans le budget du tour. Une erreur du site arrête la
// lecture et met la source en attente ; le budget épuisé laisse la suite au tour suivant.
func (c *Collector) readUbuntu(ctx context.Context, cves, ecos []string) error {
	fctx, cancel := context.WithTimeout(ctx, DistroBudget)
	defer cancel()
	for i, cve := range cves {
		if i > 0 && !sleepCtx(fctx, UbuntuSpacing) {
			return nil
		}
		sts, err := c.Ubuntu.Status(fctx, cve, ecos)
		switch {
		case err != nil && fctx.Err() != nil && ctx.Err() == nil:
			return nil
		case err != nil:
			c.ubuntuRetry = time.Now().Add(DistroRetry)
			_ = c.Store.FeedError(ctx, store.FeedUbuntu, err.Error())
			return err
		}
		if err := c.Store.SaveUbuntuStatus(ctx, cve, sts, time.Now()); err != nil {
			return err
		}
	}
	return nil
}

// sleepCtx attend d, ou rend faux si ctx se termine avant.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func warnUbuntu(err error) []string {
	if err == nil {
		return nil
	}
	return []string{"suivi Ubuntu : " + err.Error()}
}
