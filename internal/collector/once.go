package collector

import "context"

// MatchOnce rapproche l'inventaire d'OSV (et du NIST par CPE pour les serveurs hors
// distribution) et met à jour les sources de priorité (KEV, EPSS, NVD),
// pour une analyse ponctuelle (argonis check) : ni historique, ni alerte, ni journal des
// correctifs. Contrairement à Run, un rapprochement partiel (fiches non récupérées) est une
// erreur (*PartialError), et les avertissements des sources de priorité sont rendus à
// l'appelant, qui décide si le verdict tient sans elles.
func (c *Collector) MatchOnce(ctx context.Context) (warnings []string, err error) {
	if err := c.Match(ctx); err != nil {
		return nil, err
	}
	warnings = c.refreshCPE(ctx)
	warnings = append(warnings, c.refreshIntel(ctx, c.KEV, c.EPSS)...)
	return append(warnings, c.refreshNVD(ctx)...), nil
}
