package notify

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/LightInn/argonis/internal/impact"
	"github.com/LightInn/argonis/internal/store"
)

// Une faille n'est pas une tâche : la même mise à jour d'image en corrige cent. Les alertes
// se rangent donc sous le geste du plan d'action qui les corrige (store.Actions) : un geste
// qui corrige plusieurs failles nouvelles fait une seule alerte, et un geste déjà annoncé
// n'est pas réannoncé quand une faille de plus s'y ajoute, sauf si elle le rend plus pressant.

// gestures : les gestes du plan, par identifiant, et le geste de chaque constat.
type gestures struct {
	by  map[string]*store.Action
	key func(*store.Finding) string
}

func (n *Notifier) gestures(ctx context.Context) (gestures, error) {
	plan, err := n.Store.Actions(ctx, "", "")
	if err != nil {
		return gestures{}, err
	}
	key, err := n.Store.GestureKeys(ctx)
	if err != nil {
		return gestures{}, err
	}
	g := gestures{by: make(map[string]*store.Action, len(plan.Actions)), key: key}
	for i := range plan.Actions {
		a := &plan.Actions[i]
		g.by[a.ID] = a
		for _, m := range a.Merged() { // gestes fondus dans celui-ci (même image de base)
			g.by[m] = a
		}
	}
	return g, nil
}

// of : le geste qui corrige ce constat, s'il est dans le plan.
func (g gestures) of(f *store.Finding) (string, bool) {
	a, ok := g.by[g.key(f)]
	if !ok {
		return g.key(f), false
	}
	return a.ID, a.Corrects(f.VulnID)
}

// absorb sépare les constats à annoncer de ceux dont le geste a déjà été annoncé à ce
// niveau, ou décidé (en cours, reporté, risque accepté : la décision ne tait que les failles que
// le geste corrigeait ce jour-là, et tombe dès qu'il change) : ces derniers sont notés sans
// message, le geste reste dans le plan et le rapport.
func (g gestures) absorb(fresh []store.Finding, known map[string]int) (send, quiet []store.Finding) {
	for _, f := range fresh {
		if k, ok := g.of(&f); ok && (known[k] >= store.LevelRank(f.Level()) || g.by[k].Silences(&f)) {
			quiet = append(quiet, f)
			continue
		}
		send = append(send, f)
	}
	return send, quiet
}

// announced : les gestes que ces constats annoncent, avec leur niveau.
func (g gestures) announced(sent []store.Finding) map[string]int {
	out := map[string]int{}
	for _, f := range sent {
		if k, ok := g.of(&f); ok {
			out[k] = max(out[k], store.LevelRank(f.Level()))
		}
	}
	return out
}

// group range les constats : un geste qui corrige plusieurs failles nouvelles fait une seule
// alerte ; les autres restent une alerte par faille (avec toutes ses cibles). Les alertes
// les plus pressantes d'abord.
func (n *Notifier) group(ctx context.Context, fresh []store.Finding, g gestures) []Item {
	by := map[string][]store.Finding{}
	vulns := map[string]map[string]bool{}
	for _, f := range fresh {
		if k, ok := g.of(&f); ok {
			by[k] = append(by[k], f)
			if vulns[k] == nil {
				vulns[k] = map[string]bool{}
			}
			vulns[k][f.VulnID] = true
		}
	}
	var single []store.Finding
	for _, f := range fresh {
		k, ok := g.of(&f)
		if !ok || len(vulns[k]) < 2 {
			single = append(single, f)
		}
	}
	keys := make([]string, 0, len(by))
	for k := range by {
		if len(vulns[k]) >= 2 {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	out := make([]Item, 0, len(keys)+len(single))
	for _, k := range keys {
		out = append(out, n.gestureItem(ctx, g.by[k], by[k], len(vulns[k])))
	}
	out = append(out, n.Items(ctx, single)...)
	sortItems(out)
	return out
}

// sortItems : les alertes les plus pressantes d'abord.
func sortItems(items []Item) {
	slices.SortStableFunc(items, func(a, b Item) int {
		return cmp.Or(boolCmp(b.Pressing(), a.Pressing()), cmp.Compare(b.Priority, a.Priority))
	})
}

func boolCmp(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// gestureItem : une alerte pour un geste. Son score, son impact et son statut sont ceux de la
// faille la plus pressante ; le résumé dit le geste et ce qu'il corrige.
//
//	ARGONIS [9.8/10] #RCE - blog, api +3
//	Mettre à jour l'image nginx : corrige 12 failles nouvelles, dont CVE-2026-1234 (exploitée).
//	https://argonis.exemple.fr/correctifs#image-nginx (patchée)
//
// Un geste de dépendances dit les paquets à monter, comme sa première étape :
//
//	Monter log4j-core 2.14.1 → 2.25.4 (dans /app/lib/log4j-core-2.14.1.jar) : corrige 2 failles nouvelles, dont GHSA-jfh8-c2jp-5v3q (exploitée).
func (n *Notifier) gestureItem(ctx context.Context, a *store.Action, fs []store.Finding, count int) Item {
	top := fs[0]
	for _, f := range fs[1:] {
		if boolCmp(Critical(f), Critical(top)) > 0 || (Critical(f) == Critical(top) && f.Priority > top.Priority) {
			top = f
		}
	}
	it := n.Items(ctx, []store.Finding{top})[0]
	it.Gesture = a.ID
	for _, f := range fs {
		it.Score = max(it.Score, f.Score)
		it.KEV, it.Exposed = it.KEV || f.KEV, it.Exposed || f.Exposed
		if name := DisplayName(f); !slices.Contains(it.Targets, name) {
			it.Targets = append(it.Targets, name)
		}
	}
	it.Project = projects(it.Targets)
	why := ""
	if top.KEV {
		why = " (exploitée)"
	}
	it.Summary = gestureSummary(a, fs, count, top.VulnID+why)
	if n.Link != "" {
		it.Link = GestureLink(n.Link, a.ID)
	}
	it.Status = impact.Status(top.CVEs, top.Fixed)
	return it
}

// gestureSummary : le résumé de l'alerte d'un geste. Celui des dépendances nomme les paquets et
// leur version cible (la première étape du geste), ceux des failles nouvelles fs d'abord, sans
// les fichiers s'ils ne tiennent pas.
func gestureSummary(a *store.Action, fs []store.Finding, count int, top string) string {
	fixes := fmt.Sprintf("corrige %d failles nouvelles, dont %s.", count, top)
	if rb := a.RebuildBy(); rb != "" {
		return rebuildSummary(a.Title, rb, fixes)
	}
	if len(a.Packages) == 0 {
		return strings.TrimSuffix(a.Title, ".") + " : " + fixes
	}
	ps := freshFirst(a.Packages, fs)
	s := "Monter " + store.Upgrades(ps, 3, true) + " : " + fixes
	if utf8.RuneCountInString(s) > summaryMax {
		s = "Monter " + store.Upgrades(ps, 3, false) + " : " + fixes
	}
	return s
}

// rebuildSummary : le résumé d'un geste qui reconstruit vos images dit d'où elles le sont :
//
//	Migrer Alpine 3.18 vers Alpine 3.25 sur 2 images : corrige 3 failles nouvelles, dont CVE-2026-1234. À reconstruire par vous : dépôt forge.exemple.fr/paiement/api.
//
// Sans la place, le dépôt passe avant le titre : c'est lui qui dit à l'équipe que l'alerte est la sienne.
func rebuildSummary(title, rb, fixes string) string {
	title = strings.TrimSuffix(title, ".")
	if strings.HasSuffix(title, ")") {
		if i := strings.LastIndex(title, " ("); i > 0 {
			title = title[:i] // « (plus suivie par la sécurité depuis mai 2025) » : le lien le dit
		}
	}
	rb = "À" + strings.TrimPrefix(rb, "à")
	if s := title + " : " + fixes + " " + rb + "."; utf8.RuneCountInString(s) <= summaryMax {
		return s
	}
	return rb + " : " + fixes
}

// freshFirst : les paquets du geste, ceux qui portent une faille nouvelle en tête, chaque groupe
// dans l'ordre du geste. Une copie : les paquets du plan sont partagés.
func freshFirst(ps []store.ActionPackage, fs []store.Finding) []store.ActionPackage {
	fresh := func(p store.ActionPackage) bool {
		return slices.ContainsFunc(fs, func(f store.Finding) bool { return f.Package == p.Name && f.Version == p.From })
	}
	out := slices.Clone(ps)
	slices.SortStableFunc(out, func(p, q store.ActionPackage) int { return boolCmp(fresh(q), fresh(p)) })
	return out
}

// GestureLink : l'adresse d'un geste dans À faire (son ancre ouvre sa ligne).
func GestureLink(dashboard, id string) string {
	return strings.TrimRight(dashboard, "/") + "/correctifs#" + store.Anchor(id)
}
