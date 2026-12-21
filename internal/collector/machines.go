package collector

import (
	"cmp"
	"context"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/LightInn/argonis/internal/ingest"
	"github.com/LightInn/argonis/internal/report"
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
	live := *iv
	live.OnSources = func(ctx context.Context, ss []report.Source) {
		if err := c.Store.ReplaceScanSources(context.WithoutCancel(ctx), name, report.RuntimeSourceKinds, ss, false); err != nil {
			slog.Warn("relevé des sources", "machine", name, "erreur", err)
		}
	}
	r, err := live.Build(ctx, func(ctx context.Context, ids []string) ([]string, error) {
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

// InventoryTargets relit les cibles ids (revérification d'un geste), machine par machine : sur
// chacune, l'hôte s'il en fait partie et les seuls conteneurs visés. Les autres cibles, leurs
// paquets et l'état de leurs machines restent tels quels. Les secondaires relisent les leurs
// d'eux-mêmes (tâche « scan ») : leurs cibles n'arrivent pas ici. Chaque cible qui n'a pas pu
// être relue est notée avec sa raison (store.RecheckUnread) : la revérification n'en conclut rien.
func (c *Collector) InventoryTargets(ctx context.Context, ids []string) ([]string, error) {
	warnings, err := c.refreshCoolify(ctx, nil)
	if err != nil {
		return warnings, err
	}
	places, err := c.Store.TargetPlaces(ctx, ids)
	if err != nil {
		return warnings, err
	}
	unread := map[string]string{}
	for _, id := range ids {
		if !slices.ContainsFunc(places, func(p store.TargetPlace) bool { return p.ID == id }) {
			unread[id] = id + " n'est plus connue d'Argonis"
		}
	}
	byNode := map[string][]store.TargetPlace{}
	for _, p := range places {
		byNode[p.Node] = append(byNode[p.Node], p)
	}
	machines, w := c.machinesOf(ctx, byNode)
	warnings = append(warnings, w...)
	w, err = c.inventoryNodes(ctx, machines, byNode, unread)
	warnings = append(warnings, w...)
	// Même interrompue, l'analyse dit ce qu'elle n'a pas relu.
	if uerr := c.Store.RecheckUnread(context.WithoutCancel(ctx), unread); uerr != nil {
		warnings = append(warnings, "revérifications : "+uerr.Error())
	}
	return warnings, err
}

// inventoryNodes relit, machine par machine, les cibles de byNode, et note dans unread celles
// qui n'ont pas pu l'être.
func (c *Collector) inventoryNodes(ctx context.Context, machines map[string]Inventorier, byNode map[string][]store.TargetPlace, unread map[string]string) ([]string, error) {
	var warnings []string
	for _, node := range slices.Sorted(maps.Keys(byNode)) {
		if ctx.Err() != nil {
			return warnings, ctx.Err()
		}
		iv, ok := machines[node]
		if !ok {
			warnings = append(warnings, node+" : machine introuvable, ses cibles n'ont pas été relues")
			for _, p := range byNode[node] {
				unread[p.ID] = node + " : machine introuvable (arrêtée, renommée ou supprimée)"
			}
			continue
		}
		w, err := c.inventorySome(ctx, node, &iv, byNode[node], unread)
		for _, x := range w {
			warnings = append(warnings, node+" : "+x)
		}
		if err != nil {
			warnings = append(warnings, node+" : "+err.Error())
			for _, p := range byNode[node] {
				unread[p.ID] = cmp.Or(unread[p.ID], node+" : "+err.Error())
			}
		}
	}
	return warnings, nil
}

// machinesOf : la manière de lire chaque machine de byNode, cette machine comprise. Les sources
// (Incus, Proxmox…) ne sont listées que si l'une de leurs machines est visée.
func (c *Collector) machinesOf(ctx context.Context, byNode map[string][]store.TargetPlace) (map[string]Inventorier, []string) {
	out := map[string]Inventorier{c.NodeName(): c.Inventorier}
	if len(byNode) == 1 && byNode[c.NodeName()] != nil {
		return out, nil
	}
	var warnings []string
	for _, src := range c.Sources {
		machines, w, err := src.Machines(ctx, c.NodeName(), c.Inventorier)
		warnings = append(warnings, w...)
		if err != nil {
			warnings = append(warnings, err.Error())
			continue
		}
		for _, m := range machines {
			if byNode[m.Name] != nil {
				out[m.Name] = m.Inventorier
			}
		}
	}
	return out, warnings
}

// inventorySome relit, sur une machine, l'hôte s'il est visé et les conteneurs visés, puis
// enregistre ce seul inventaire. Il note dans unread les cibles visées qu'il n'a pas relues.
func (c *Collector) inventorySome(ctx context.Context, node string, iv *Inventorier, places []store.TargetPlace, unread map[string]string) ([]string, error) {
	host := false
	ids := make([]string, 0, len(places))
	want := map[string]bool{}
	for _, p := range places {
		ids = append(ids, p.ID)
		if p.Kind == store.KindHost {
			host = true
		} else {
			want[p.ID] = true
		}
	}
	var keep func(string) bool
	if len(want) > 0 {
		keep = func(name string) bool { return want[ingest.TargetID(node, store.KindContainer, name)] }
	}
	r, err := iv.BuildOnly(ctx, func(ctx context.Context, ids []string) ([]string, error) {
		return ingest.MissingImages(ctx, c.Store, node, ids)
	}, host, keep)
	if err != nil {
		return r.Warnings, err
	}
	if err := ingest.ApplyTargets(ctx, c.Store, node, r, ids); err != nil {
		return r.Warnings, err
	}
	for _, p := range places {
		if why := notRead(node, p, &r); why != "" {
			unread[p.ID] = why
		}
	}
	return r.Warnings, nil
}

// notRead dit pourquoi l'inventaire partiel r n'a pas relu la cible p ("" : relue). Une
// cible qui garde ses paquets précédents (hôte ou image illisible, liste des conteneurs
// indisponible) ou qui n'est plus là n'a pas été revérifiée : rien n'est conclu sur elle.
func notRead(node string, p store.TargetPlace, r *report.Report) string {
	if p.Kind == store.KindHost {
		switch {
		case r.NoHost:
			return node + " : hôte non lu (lecture de l'hôte désactivée sur cette machine)"
		case r.Host.Error != "":
			return node + " : hôte illisible (" + r.Host.Error + ")"
		}
		return ""
	}
	if !r.DockerOK {
		return p.Name + " : liste des conteneurs indisponible sur " + node
	}
	i := slices.IndexFunc(r.Containers, func(c report.Container) bool { return ingest.TargetID(node, store.KindContainer, c.Name) == p.ID })
	if i < 0 {
		return p.Name + " n'est plus en marche sur " + node
	}
	if inv := r.Images[r.Containers[i].ImageID]; inv.Error != "" {
		return p.Name + " : image illisible (" + inv.Error + ")"
	}
	return ""
}
