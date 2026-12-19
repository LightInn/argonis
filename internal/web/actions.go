package web

import (
	"encoding/json"
	"net/url"

	"github.com/LightInn/argonis/internal/store"
)

// États des cases de la carte (voir static/atlas.js) : la couleur dit ce qu'il y a
// à faire, pas combien de failles il y a.
const (
	tileUnknown = iota // pas encore analysée
	tileOK             // rien à faire
	tileMinor          // des mises à jour sans urgence
	tileHigh           // une mise à jour importante
	tileUrgent         // à faire maintenant
)

type metaTile struct {
	S     int    `json:"s"`
	Href  string `json:"href"`
	Label string `json:"label"`
}

type metaIsland struct {
	Name  string     `json:"name"`
	Tiles []metaTile `json:"tiles"`
}

// mapScene : une île par projet, une case par cible, colorée par l'action la plus pressante.
func mapScene(targets []store.TargetSummary, actions []store.Action) string {
	state := map[string]int{}
	for _, a := range actions {
		s := tileMinor
		switch {
		case a.Urgent:
			s = tileUrgent
		case a.Priority >= 50:
			s = tileHigh
		}
		for _, t := range a.Targets {
			state[t.ID] = max(state[t.ID], s)
		}
	}
	var islands []metaIsland
	idx := map[string]int{}
	for _, t := range targets {
		if !t.Present {
			continue
		}
		name := t.Project
		switch {
		case name != "":
		case t.CoolifyProject != "":
			name = t.CoolifyProject
		case t.Kind == store.KindHost:
			name = t.Node
		case t.Platform:
			name = "Coolify"
		default:
			name = "Autres conteneurs"
		}
		i, ok := idx[name]
		if !ok {
			i = len(islands)
			idx[name] = i
			islands = append(islands, metaIsland{Name: name})
		}
		s, ok := state[t.ID]
		if !ok {
			s = tileOK
			if t.ScannedAt.IsZero() {
				s = tileUnknown
			}
		}
		label := t.Name
		if t.CoolifyName != "" {
			label = t.CoolifyName
		}
		islands[i].Tiles = append(islands[i].Tiles, metaTile{S: s, Href: "/targets/" + url.PathEscape(t.ID), Label: label})
	}
	b, _ := json.Marshal(map[string]any{"kind": "map", "islands": islands})
	return string(b)
}

// gaugeScene : la barre d'une action, avant → après.
func gaugeScene(a store.Action) string {
	s := tileMinor
	switch {
	case a.Urgent:
		s = tileUrgent
	case a.Priority >= 50:
		s = tileHigh
	}
	b, _ := json.Marshal(map[string]any{"kind": "gauge", "before": a.Before, "fixes": a.Fixes, "s": s})
	return string(b)
}
