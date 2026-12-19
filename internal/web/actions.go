package web

import (
	"cmp"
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
		for _, t := range a.Targets {
			state[t.ID] = max(state[t.ID], actionTile(a))
		}
	}
	var islands []metaIsland
	idx := map[string]int{}
	for _, t := range targets {
		if !t.Present {
			continue
		}
		name := islandOf(t)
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
		islands[i].Tiles = append(islands[i].Tiles, metaTile{S: s, Href: "/targets/" + url.PathEscape(t.ID), Label: cmp.Or(t.CoolifyName, t.Name)})
	}
	b, _ := json.Marshal(map[string]any{"kind": "map", "islands": islands})
	return string(b)
}

// islandOf : le projet de la cible, sinon son projet Coolify, sa machine (hôte), la
// plateforme Coolify elle-même, ou les autres conteneurs.
func islandOf(t store.TargetSummary) string {
	switch {
	case t.Project != "":
		return t.Project
	case t.CoolifyProject != "":
		return t.CoolifyProject
	case t.Kind == store.KindHost:
		return t.Node
	case t.Platform:
		return "Coolify"
	}
	return "Autres conteneurs"
}

// actionTile : la couleur d'une action, selon son urgence.
func actionTile(a store.Action) int {
	switch {
	case a.Urgent:
		return tileUrgent
	case a.Priority >= 50:
		return tileHigh
	}
	return tileMinor
}

// gaugeScene : la barre d'une action, avant → après.
func gaugeScene(a store.Action) string {
	b, _ := json.Marshal(map[string]any{"kind": "gauge", "before": a.Before, "fixes": a.Fixes, "s": actionTile(a)})
	return string(b)
}
