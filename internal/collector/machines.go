package collector

import (
	"context"
	"slices"
	"time"

	"github.com/LightInn/argonis/internal/ingest"
	"github.com/LightInn/argonis/internal/store"
)

// Machine est une machine à inventorier : un nom et la manière de la lire.
type Machine struct {
	Name        string
	Inventorier Inventorier
}

// MachineSource fournit des machines en plus de l'hôte local (par exemple les instances
// d'un hôte Incus). Chaque machine est inventoriée comme l'hôte : ajouter un connecteur
// revient à implémenter cette interface, sans toucher au reste du collecteur.
//
// host est le nom de l'hôte local et base porte les réglages communs (dossier temporaire,
// images « développées », scanners) que la source recopie dans ses machines.
type MachineSource interface {
	// Machines renvoie les machines du moment. err non nul : la liste n'a pas pu être
	// lue, les machines déjà connues sont gardées telles quelles. Sinon, toute machine
	// « hôte.… » connue et absente de la liste (instance arrêtée ou supprimée) est retirée.
	Machines(ctx context.Context, host string, base Inventorier) (machines []Machine, warnings []string, err error)
}

// inventoryMachine inventorie une machine et l'enregistre dans la base. Les
// avertissements déjà collectés (prior) sont joints à ceux de l'inventaire.
func (c *Collector) inventoryMachine(ctx context.Context, name string, iv *Inventorier, prior []string) ([]string, error) {
	r, err := iv.Build(ctx, func(ctx context.Context, ids []string) ([]string, error) {
		return ingest.MissingImages(ctx, c.Store, name, ids)
	})
	warnings := slices.Concat(prior, r.Warnings)
	if err != nil {
		return warnings, err
	}
	r.Node, r.Version, r.IntervalS = name, c.Version, int64(c.Interval/time.Second)
	r.Warnings = warnings
	return warnings, ingest.Apply(ctx, c.Store, name, store.RolePrimary, r)
}
