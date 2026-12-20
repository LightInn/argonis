package collector

import (
	"context"
	"time"

	"github.com/LightInn/argonis/internal/intel"
)

// CPEAPI lit au NIST les failles d'un produit par son CPE (voir intel.NVD.Product). Le même
// client que NVDAPI : les deux lectures partagent le rythme permis par la clé.
type CPEAPI interface {
	Product(ctx context.Context, product string) ([]intel.CPEVuln, error)
}

// Rythme des failles par CPE : un produit est relu chaque jour (le NIST complète ses plages au
// fil des analyses), et une heure après un échec.
const (
	CPEMaxAge = 24 * time.Hour
	CPERetry  = time.Hour
)

// CPEBudget borne la lecture de tous les produits d'un tour (variable : les tests la raccourcissent).
var CPEBudget = 3 * time.Minute

// refreshCPE met à jour les failles des serveurs qu'OSV ne connaît pas (dépôt de l'éditeur,
// installation à la main), produit par produit. Lu après l'envoi des alertes : une source lente
// ou limitée ne les retarde pas ; une faille nouvelle part avec les alertes du tour suivant.
func (c *Collector) refreshCPE(ctx context.Context) []string {
	if c.CPE == nil {
		return nil
	}
	wanted, err := c.Store.CPEWanted(ctx, CPEMaxAge, CPERetry)
	if err != nil {
		return []string{"NVD (CPE) : " + err.Error()}
	}
	if len(wanted) == 0 {
		return nil
	}
	bctx, cancel := context.WithTimeout(ctx, CPEBudget)
	defer cancel()
	for _, p := range wanted {
		vs, err := c.CPE.Product(bctx, p)
		if err != nil {
			// Les produits suivants restent demandés : ils passent au prochain tour.
			_ = c.Store.CPEError(ctx, p, err.Error())
			return []string{"NVD (CPE " + p + ") : " + err.Error()}
		}
		if err := c.Store.ReplaceCPE(ctx, p, vs); err != nil {
			return []string{"NVD (CPE " + p + ") : " + err.Error()}
		}
	}
	return nil
}
