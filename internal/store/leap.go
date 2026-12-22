package store

import (
	"slices"
	"strings"

	"github.com/LightInn/argonis/internal/bump"
)

// L'ampleur d'une montée. Un CI vert sur un manifeste ne dit rien des index, des clients ni des
// données d'un logiciel qui change de version majeure : ces montées se préparent, elles ne se
// fusionnent pas d'un clic. Les mêmes règles valent pour une montée écrite dans un dépôt (PR de
// Renovate) et pour une image que rien ne déclare (stayInSeries).

// leapOf : l'ampleur du saut entre deux versions (bump.Major, Minor ou Patch) ; "" quand elles ne
// se comparent pas ou que ce n'est pas une montée. En 0.x, un saut de mineure est majeur.
func leapOf(from, to string) string {
	fv, ok1 := bump.ParseVersion(from)
	tv, ok2 := bump.ParseVersion(to)
	if !ok1 || !ok2 || bump.Compare(tv, fv) <= 0 {
		return ""
	}
	if t := bump.UpdateType(fv, tv); t != bump.Other {
		return t
	}
	return bump.Patch
}

// leavesSeries : to est dans une autre série que from (« 7.17.27 » → « 7.18.0 »).
func leavesSeries(from, to string) bool {
	fv, ok1 := bump.ParseVersion(from)
	tv, ok2 := bump.ParseVersion(to)
	return ok1 && ok2 && !bump.SameSeries(fv, tv)
}

// Leap : l'ampleur de la montée que propose le geste (major, minor, patch) ; "" pour les autres
// gestes et quand les versions ne se comparent pas.
func (a *Action) Leap() string {
	if a.Kind != ActImage && a.Kind != ActDep {
		return ""
	}
	if a.SeriesChange && a.To == "" {
		return leapOf(a.From, a.NextSeries)
	}
	if a.To == "" {
		if pr := a.heldPR(); pr != nil {
			return pr.Leap // chart sans version connue : l'image épinglée que monte la PR
		}
	}
	return leapOf(a.From, a.To)
}

// heldPR : la PR à préparer d'un geste dont aucune autre PR ne peut être fusionnée ; nil sinon.
func (a *Action) heldPR() *ActionPR {
	var held *ActionPR
	for _, d := range a.Declared {
		switch {
		case !d.PR.live():
		case !d.PR.Prepare:
			return nil
		case held == nil:
			held = d.PR
		}
	}
	return held
}

// ToPrepare : la seule montée connue est majeure, ou change de série : à préparer à part (notes de
// version, données, ordre), jamais à faire dans la foulée.
func (a *Action) ToPrepare() bool {
	return a.Kind == ActImage && !a.Pulled && (a.SeriesChange || a.Leap() == bump.Major || a.To == "" && a.heldPR() != nil)
}

// LeapLabel : la mention d'un geste à préparer (« majeure », « autre série »), vide sinon.
func (a *Action) LeapLabel() string {
	switch {
	case !a.ToPrepare():
		return ""
	case a.Leap() == bump.Major:
		return "majeure"
	}
	return "autre série"
}

// live : la PR n'est pas encore fusionnée.
func (p *ActionPR) live() bool { return p != nil && p.State != prMerged }

// declaredAhead : le dépôt a déjà changé de série (ligne montée, ou PR fusionnée) et attend son
// déploiement : la montée est décidée, il n'y a plus de série à protéger.
func (a *Action) declaredAhead() bool {
	return slices.ContainsFunc(a.Declared, func(d ActionDecl) bool {
		return newerVersion(d.Current, a.From) && leavesSeries(a.From, d.Current) || d.PR != nil && !d.PR.live() && d.PR.Prepare
	})
}

// inSeries : la plus haute version connue de la série en cours, d'après la vérification des
// versions (series) et les PR qui y restent.
func (a *Action) inSeries(series string) string {
	for _, d := range a.Declared {
		if d.PR.live() && !leavesSeries(a.From, d.PR.To) && newerVersion(d.PR.To, cmpStr(series, a.From)) {
			series = d.PR.To
		}
	}
	return series
}

// keepDeclared ramène les lignes de vos dépôts à la version proposée quand elle reste dans la
// série : la dernière version toutes séries confondues ne s'écrit pas à sa place.
func (a *Action) keepDeclared() {
	for i := range a.Declared {
		d := &a.Declared[i]
		if !leavesSeries(d.Current, d.Latest) {
			continue
		}
		d.beyond = d.Latest
		if a.To != "" && !leavesSeries(d.Current, a.To) && newerVersion(a.To, d.Current) {
			d.Latest = a.To
		}
	}
}

// linkNotes : le lien vers les notes de version d'une montée à préparer.
func (a *Action) linkNotes(b Bump) {
	held := a.ToPrepare() || slices.ContainsFunc(a.Declared, func(d ActionDecl) bool { return d.PR.live() && d.PR.Prepare })
	if u := cmpStr(b.URL, b.SourceURL); held && strings.HasPrefix(u, "https://") && !hasLink(a.Links, u) {
		a.Links = append(a.Links, ActionLink{Label: "Notes de version", URL: u})
	}
}

// notesOf : la mise à jour connue qui porte l'adresse des notes de version, parmi celles d'un même
// logiciel.
func notesOf(running Bump, declared []Bump) Bump {
	if running.URL != "" {
		return running
	}
	for _, b := range declared {
		if b.URL != "" {
			return b
		}
	}
	return running
}

// linkedStep : une étape d'une suite de logiciels liés, par le nom de ses images et de ses charts.
type linkedStep struct {
	label string
	names []string
}

// linkedStacks : les logiciels qui se montent dans un ordre, le premier d'abord. Un nom désigne la
// fin d'un nom d'image, ou un chart.
var linkedStacks = [][]linkedStep{
	{
		{"l'opérateur ECK", []string{"eck-operator"}},
		{"Elasticsearch", []string{"elasticsearch"}},
		{"les logiciels qui s'y connectent", []string{"kibana", "logstash", "apm-server", "elastic-agent", "filebeat", "metricbeat", "heartbeat", "auditbeat", "packetbeat"}},
	},
	{
		{"OpenSearch", []string{"opensearch"}},
		{"les logiciels qui s'y connectent", []string{"opensearch-dashboards", "logstash-oss-with-opensearch-output-plugin"}},
	},
	{
		{"l'opérateur CloudNativePG", []string{"cloudnative-pg"}},
		{"les bases PostgreSQL qu'il gère", []string{"cloudnative-pg/postgresql"}},
	},
}

// stackRank : la place du geste dans la suite, -1 s'il n'en est pas.
func stackRank(a *Action, stack []linkedStep) int {
	if a.Kind != ActImage || a.Decided() {
		return -1
	}
	name := NormImage(a.Image)
	if a.Image == "" {
		name = chartKey(a.Package)
	}
	return slices.IndexFunc(stack, func(s linkedStep) bool {
		return slices.ContainsFunc(s.names, func(n string) bool { return name == n || strings.HasSuffix(name, "/"+n) })
	})
}

// sameSite : les deux gestes touchent un même cluster, ou une même machine.
func sameSite(a, b *Action) bool {
	return slices.ContainsFunc(a.Targets, func(t ActionTarget) bool {
		return slices.ContainsFunc(b.Targets, func(u ActionTarget) bool {
			return t.Cluster != "" && t.Cluster == u.Cluster || t.Node != "" && t.Node == u.Node
		})
	})
}

// linkStacks réunit les logiciels liés dans le plan trié, dans l'ordre où ils se montent, et le dit
// sur ceux qui en attendent un autre.
func linkStacks(acts []Action) {
	for _, stack := range linkedStacks {
		var members []int
		for i := range acts {
			if stackRank(&acts[i], stack) >= 0 {
				members = append(members, i)
			}
		}
		if len(members) < 2 {
			continue
		}
		slices.SortStableFunc(members, func(i, j int) int { return stackRank(&acts[i], stack) - stackRank(&acts[j], stack) })
		for n, i := range members {
			waitFor(acts, i, members[:n], stack)
		}
		gatherStack(acts, stack)
	}
}

// waitFor note sur le geste i ceux de first à faire avant lui. Une montée qui reste dans sa série
// n'attend pas un changement de série qui se prépare.
func waitFor(acts []Action, i int, first []int, stack []linkedStep) {
	a := &acts[i]
	for _, j := range slices.Backward(first) {
		b := &acts[j]
		if stackRank(b, stack) == stackRank(a, stack) || !sameSite(a, b) || b.ToPrepare() && !a.ToPrepare() {
			continue
		}
		a.Wait = append(a.Wait, b.ID)
		a.waits = a.waits || !b.ReadyToMerge()
		a.Steps = slices.Insert(a.Steps, 0, "Après "+stack[stackRank(b, stack)].label+" (geste « "+b.Title+" ») : ce logiciel ne doit pas être plus récent que lui.")
	}
}

// gatherStack met côte à côte, dans l'ordre de la suite, ses gestes d'une même urgence : l'ordre du
// plan entre urgents, pertinents et entretien ne change pas.
func gatherStack(acts []Action, stack []linkedStep) {
	type band struct{ urgent, relevant bool }
	groups := map[band][]Action{}
	bandOf := func(a *Action) band { return band{a.Urgent, a.Relevant > 0} }
	for i := range acts {
		if stackRank(&acts[i], stack) >= 0 {
			groups[bandOf(&acts[i])] = append(groups[bandOf(&acts[i])], acts[i])
		}
	}
	out := make([]Action, 0, len(acts))
	for i := range acts {
		if stackRank(&acts[i], stack) < 0 {
			out = append(out, acts[i])
			continue
		}
		g := groups[bandOf(&acts[i])]
		slices.SortStableFunc(g, func(p, q Action) int { return stackRank(&p, stack) - stackRank(&q, stack) })
		out = append(out, g...)
		delete(groups, bandOf(&acts[i]))
	}
	copy(acts, out)
}
