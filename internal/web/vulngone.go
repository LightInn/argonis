package web

import (
	"net/http"

	"github.com/LightInn/argonis/internal/store"
)

// Une faille corrigée sort du plan, puis sa fiche est purgée de la base. Les liens des
// anciennes alertes et du journal y mènent encore : la page le dit, avec ce que l'historique
// en sait, au lieu d'une page introuvable.

// goneEvents : événements de l'historique montrés pour une faille partie.
const goneEvents = 12

// vulnGone : ce que la fiche d'une faille partie montre (vulnData.Gone).
type vulnGone struct {
	ID     string
	Events []store.HistoryEvent // le plus récent d'abord
	More   bool
	Last   *store.HistoryEvent // la dernière disparition, s'il y en a une
}

// vulnGone répond pour une faille sans fiche : ce que l'historique en sait, ou la page
// introuvable s'il n'en sait rien (adresse inventée ou mal recopiée).
func (s *Server) vulnGone(w http.ResponseWriter, r *http.Request, key string) {
	id := r.PathValue("id")
	events, more, err := s.Store.History(r.Context(), store.HistoryFilter{VulnID: id, Noise: true, Limit: goneEvents})
	if err != nil {
		s.fail(w, err)
		return
	}
	if len(events) == 0 {
		s.missing(w, r, missingVuln)
		return
	}
	g := &vulnGone{ID: id, Events: events, More: more}
	for i := range events {
		if events[i].Resolves() {
			g.Last = &events[i]
			break
		}
	}
	s.renderCached(w, r, key, "vuln", "layout", vulnData{Tab: pageFailles, Version: s.Version, Gone: g})
}
