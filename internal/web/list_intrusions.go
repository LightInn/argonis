package web

// « Intrusions » : des vues par état de machine et une tuile par machine, pour aller droit à
// celle qui demande quelque chose. Les signaux et leurs formulaires ne changent pas.

import (
	"net/url"
	"slices"

	"github.com/LightInn/argonis/internal/web/grid"
)

const (
	viewSignals    = "signaux"
	viewPending    = "a-valider"
	viewUnverified = "non-verifiees"
	viewClean      = "saines"
)

var intrusionViews = []struct{ key, label string }{
	{"", "Toutes les machines"},
	{viewSignals, "Avec des signaux"},
	{viewPending, "Référence à valider"},
	{viewUnverified, "Non vérifiées"},
	{viewClean, "Saines"},
}

// machineTile : une machine en bref. State ne repose pas sur la couleur seule : Label le dit.
type machineTile struct{ Node, State, Label string }

func (m *intrusionMachine) pending() bool { return m.Baseline && !m.Validated && !m.Monitored }

func (m *intrusionMachine) inView(view string) bool {
	switch view {
	case viewSignals:
		return m.Active > 0
	case viewPending:
		return m.pending()
	case viewUnverified:
		return m.Unverified
	case viewClean:
		return m.Clean
	}
	return true
}

func (m *intrusionMachine) tile() machineTile {
	t := machineTile{Node: m.Node, State: "calm", Label: "surveillée"}
	switch {
	case m.Active > 0:
		t.State, t.Label = "crit", count(m.Active, "signal", "signaux")
	// Un contrôle qui a échoué passe avant une référence à valider : la tuile ne doit pas le taire.
	case m.Unverified:
		t.State, t.Label = "moy", "non vérifiée"
	case m.pending():
		t.State, t.Label = "blue", "à valider"
	case m.Clean:
		t.State, t.Label = "basse", "saine"
	}
	return t
}

// views prépare les onglets et les tuiles sur toutes les machines, puis ne garde que celles de
// la vue demandée. La relecture commune des références ne se montre qu'avec toutes, ou avec
// les machines à valider.
func (d *intrusionData) views(q url.Values) {
	d.View = q.Get(paramView)
	if !slices.ContainsFunc(intrusionViews, func(v struct{ key, label string }) bool { return v.key == d.View }) {
		d.View = ""
	}
	st := grid.State{Path: "/intrusions", Query: url.Values{paramView: {d.View}}}
	if d.Closed {
		st.Query.Set("closed", "1")
	}
	presets := make([]grid.Preset, len(intrusionViews))
	for i, v := range intrusionViews {
		n := 0
		for j := range d.Machines {
			if d.Machines[j].inView(v.key) {
				n++
			}
		}
		presets[i] = grid.Preset{Label: v.label, Set: url.Values{paramView: {v.key}}, Count: n}
	}
	d.Tabs = st.Tabs(presets)
	d.ClosedHref = st.Href(nil, "closed")
	if !d.Closed {
		d.ClosedHref = st.Href(url.Values{"closed": {"1"}}, "closed")
	}
	d.Total = len(d.Machines)
	for i := range d.Machines {
		d.Tiles = append(d.Tiles, d.Machines[i].tile())
	}
	if d.View != "" {
		d.Machines = slices.DeleteFunc(d.Machines, func(m intrusionMachine) bool { return !m.inView(d.View) })
		if d.View != viewPending {
			d.Fleet = nil
		}
	}
}
