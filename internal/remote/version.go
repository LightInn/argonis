package remote

import "github.com/LightInn/argonis/internal/store"

// ActionVersion : pour un geste `version` (ajouté en v0.20), un logiciel dont la version n'a pas
// été déterminée (module principal d'un binaire Go en « (devel) »). Ses failles ne sont pas
// évaluées : masquées avec la raison `version_unknown`, même exploitées. Geste d'entretien,
// jamais urgent.
type ActionVersion struct {
	Modules   []string `json:"modules"`   // modules Go sans version
	Binaries  []string `json:"binaries"`  // leurs binaires dans l'image ou sur la machine
	Vulns     int      `json:"vulns"`     // failles non évaluées
	Exploited int      `json:"exploited"` // dont exploitées en vrai (KEV), ailleurs
	Host      bool     `json:"host"`      // binaire de la machine : aucune image où lire sa version
}

func versionOf(v *store.ActionVersion) *ActionVersion {
	if v == nil {
		return nil
	}
	return &ActionVersion{Modules: v.Modules, Binaries: v.Binaries, Vulns: v.Vulns, Exploited: v.Exploited, Host: v.Host}
}
