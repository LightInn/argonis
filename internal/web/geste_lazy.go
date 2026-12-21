package web

import (
	"net/http"
	"net/url"
	"slices"

	"github.com/LightInn/argonis/internal/store"
)

// Le détail d'un geste (étapes, commande, revérification, décision) ne se rend qu'à son
// dépliage : sur un parc de travail, À faire rendait d'avance le détail replié de chacun de
// ses gestes (672 Ko de page, 7,8 Mo alloués). La page ne porte que les lignes ; le détail
// d'une ligne vient de /correctifs/geste quand on l'ouvre, depuis le même plan rangé de la
// même façon (même page, même partie, même filtre), puis du cache des pages.

const pathGeste = "/correctifs/geste"

// paramPage, paramPart : la page et la partie de la liste d'où vient la ligne, pour la
// retrouver telle qu'affichée (les lignes regroupent les gestes d'une même partie).
const (
	paramPage = "p"
	paramPart = "part"

	pageApercu = "apercu" // la ligne vient de l'aperçu ; sinon de À faire

	partNow     = "now"
	partLater   = "later"
	partDecided = "decided"
)

// lazyRows donne à chaque ligne l'adresse de son détail. La ligne se désigne par son premier
// geste.
func lazyRows(rows []actionRow, base url.Values) {
	for i := range rows {
		q := url.Values{"id": {rows[i].First.ID}}
		for k, v := range base {
			if v[0] != "" {
				q[k] = v
			}
		}
		rows[i].Lazy = pathGeste + "?" + q.Encode()
	}
}

// gesteDetail : le détail d'une ligne de gestes, chargé à son dépliage.
func (s *Server) gesteDetail(w http.ResponseWriter, r *http.Request) {
	key := s.pageKey(r)
	if s.serveCached(w, r, key) {
		return
	}
	plan, err := s.Store.Actions(r.Context(), "", "")
	if err != nil {
		s.fail(w, err)
		return
	}
	q := r.URL.Query()
	id := q.Get("id")
	// Seuls les gestes rangés sur la même ligne que le premier comptent : la ligne se
	// reconstruit sans refaire toute la page.
	i := slices.IndexFunc(plan.Actions, func(a store.Action) bool { return a.ID == id })
	if i < 0 {
		s.render(w, pageCorrectifs, "arbody-gone", nil)
		return
	}
	k := rowKeyOf(&plan.Actions[i])
	same := func(a *store.Action) bool { return rowKeyOf(a) == k }
	var now, later, decided []actionRow
	if q.Get(paramPage) == pageApercu {
		var mine []store.Action
		for _, a := range plan.Actions {
			if same(&a) {
				mine = append(mine, a)
			}
		}
		_, now, later = overviewRows(mine)
	} else {
		d := correctifsData{Plan: plan, Kind: q.Get("kind")}
		now, later, decided = d.rows(same)
	}
	rows := now
	switch q.Get(paramPart) {
	case partLater:
		rows = later
	case partDecided:
		rows = decided
	}
	for i := range rows {
		if rows[i].First.ID == id {
			s.renderCached(w, r, key, pageCorrectifs, "arbody", rows[i])
			return
		}
	}
	// Corrigé, décidé ou regroupé autrement depuis l'affichage de la page.
	s.render(w, pageCorrectifs, "arbody-gone", nil)
}
