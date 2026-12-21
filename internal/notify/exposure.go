package notify

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/impact"
	"github.com/LightInn/argonis/internal/store"
)

// Une base ou un cache joignables d'Internet se font voler ou chiffrer contre rançon sans
// aucune faille : leur geste « Fermer … à Internet » (store.ActExpose) alerte de lui-même, même
// s'il ne corrige aucune faille. Une fois par geste, c'est-à-dire par machine et par service, et
// par destination : l'annonce est gardée en base avec celles des autres gestes
// (notified_gestures), et oubliée quand le geste quitte le plan (base fermée), pour être refaite
// si elle rouvre. De même pour une interface d'administration ouverte (tableau de bord de
// Coolify, API Docker…, store.ActionService.Admin). Jamais pour une exposition déclarée interne
// (le geste n'existe pas), ni pour une exposition « à vérifier » (machine sans adresse
// publique), ni pour un geste décidé.
//
//	ARGONIS [10.0/10] #EXPOSITION - db1
//	Fermer Redis à Internet sur db1 (port 6379 ouvert, sans mot de passe). N'importe qui y entre…
//	https://argonis.exemple.fr/correctifs#expose-db1-host-redis-redis-server (à fermer)

// TagExposure : la catégorie des alertes d'exposition (aucune faille, une base ouverte).
var TagExposure = impact.Tag{Code: "EXPOSITION", Label: "base, cache ou interface d'administration joignable d'Internet"}

// StatusToClose : le statut d'une alerte d'exposition.
const StatusToClose = "à fermer"

// rankUrgent : le rang d'une annonce urgente, celui des gestes d'exposition.
var rankUrgent = store.LevelRank(store.PriorityUrgent)

// alertsExposure : le geste est une exposition à annoncer. Urgent, ni à vérifier ni décidé.
func alertsExposure(a *store.Action) bool {
	return a.Kind == store.ActExpose && a.Urgent && !a.ToCheck && !a.Decided()
}

// pressingExposure : la base n'exige aucun mot de passe (ou l'équivalent) ; n'importe qui y entre
// dès maintenant. Son alerte passe même si un message est déjà parti aujourd'hui, comme une
// faille exploitée sur une cible exposée. Les autres attendent le message du jour.
func pressingExposure(a *store.Action) bool {
	return a.Service != nil && len(a.Service.Risks) > 0
}

// exposures : les gestes d'exposition du plan pas encore annoncés à cette destination, les plus
// pressants d'abord.
func (g gestures) exposures(known map[string]int) []*store.Action {
	var out []*store.Action
	for k, a := range g.by {
		if k == a.ID && alertsExposure(a) && known[a.ID] < rankUrgent {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, func(a, b *store.Action) int {
		return cmp.Or(boolCmp(pressingExposure(b), pressingExposure(a)), cmp.Compare(b.Priority, a.Priority), strings.Compare(a.ID, b.ID))
	})
	return out
}

// exposureItem : l'alerte d'un geste d'exposition. fs : les constats nouveaux rangés sous ce
// geste (faille exploitée sans correctif sur la base), annoncés avec lui.
func (n *Notifier) exposureItem(a *store.Action, fs []store.Finding) Item {
	it := Item{
		ID: a.ID, Score: min(10, float64(a.Priority)/10), Tag: TagExposure, Project: a.Project,
		Priority: a.Priority, Level: store.PriorityUrgent, Exposed: true, Gesture: a.ID, Status: StatusToClose,
		Link: "-", open: true, pressing: pressingExposure(a), // sans adresse du dashboard, aucun lien
	}
	if n.Link != "" {
		it.Link = GestureLink(n.Link, a.ID)
	}
	for _, t := range a.Targets {
		if !slices.Contains(it.Targets, t.Name) {
			it.Targets = append(it.Targets, t.Name)
		}
	}
	it.Project = cmp.Or(it.Project, projects(it.Targets))
	why := "Joignable de tout Internet : une base s'y fait voler ou chiffrer contre rançon sans aucune faille."
	if a.Service != nil && a.Service.Admin {
		why = "Joignable de tout Internet : une interface d'administration s'y fait prendre sans aucune faille, par un mot de passe deviné ou réutilisé."
	}
	if it.pressing {
		why = "N'importe qui y entre : fermez-la maintenant."
	}
	if i := slices.IndexFunc(fs, func(f store.Finding) bool { return f.KEV }); i >= 0 {
		it.KEV = true
		why = fs[i].VulnID + ", exploitée en vrai, la touche aussi. " + why
	}
	it.Summary = strings.TrimSuffix(a.Title, ".") + ". " + why
	return it
}

// withExposures : les alertes du message. Une par geste d'exposition, qui emporte les constats
// nouveaux rangés sous lui, puis celles des autres constats (group).
func (n *Notifier) withExposures(ctx context.Context, open []*store.Action, fresh []store.Finding, g gestures) []Item {
	if len(open) == 0 {
		return n.group(ctx, fresh, g)
	}
	isOpen := make(map[string]bool, len(open))
	for _, x := range open {
		isOpen[x.ID] = true
	}
	under := map[string][]store.Finding{}
	var rest []store.Finding
	for _, f := range fresh {
		if k, _ := g.of(&f); isOpen[k] {
			under[k] = append(under[k], f)
			continue
		}
		rest = append(rest, f)
	}
	items := make([]Item, 0, len(open))
	for _, x := range open {
		items = append(items, n.exposureItem(x, under[x.ID]))
	}
	items = append(items, n.group(ctx, rest, g)...)
	sortItems(items)
	return items
}

// keep : l'annonce d'un geste est gardée tant qu'il est dans le plan. Celle d'une base ouverte
// l'est aussi un jour après son envoi : une analyse faite pendant un redémarrage (la base ne
// tourne pas, son geste sort du plan) ne la fait pas réannoncer à l'analyse suivante. Une base
// restée fermée plus d'un jour est de nouveau annoncée si elle rouvre.
func (g gestures) keep(now time.Time) func(string, time.Time) bool {
	return func(k string, sent time.Time) bool {
		return g.by[k] != nil || (strings.HasPrefix(k, store.ActExpose+"|") && now.Sub(sent) < DigestEvery)
	}
}
