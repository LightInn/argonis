package web

import (
	"database/sql"
	"errors"
	"log/slog"
	"net/http"

	"github.com/LightInn/argonis/internal/store"
)

// nodesFragment redessine la section Machines (suivi des tâches en cours).
func (s *Server) nodesFragment(w http.ResponseWriter, r *http.Request) {
	s.renderNodes(w, r, "")
}

// renderNodes dessine la section Machines ; removed nomme la machine qu'on vient de supprimer.
func (s *Server) renderNodes(w http.ResponseWriter, r *http.Request, removed string) {
	d, err := s.settingsData(r, "cluster")
	if err != nil {
		s.fail(w, err)
		return
	}
	d.Removed = removed
	s.render(w, "partials", "nodes", d)
}

// requestNodeTask demande une tâche à un secondaire : scanner, redémarrer ou mettre à
// jour, rien d'autre. Le secondaire vient la chercher dans la minute.
func (s *Server) requestNodeTask(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return
	}
	node, kind := r.PathValue("name"), r.PathValue("kind")
	if _, err := s.Store.RequestNodeTask(r.Context(), node, kind); err != nil {
		if errors.Is(err, store.ErrUnknownTask) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.fail(w, err)
		return
	}
	slog.Info("tâche demandée à un secondaire", "machine", node, "tâche", kind)
	s.nodesFragment(w, r)
}

// removeNode supprime un secondaire du cluster (machine remplacée, enregistrée deux fois,
// éteinte pour de bon) : ses cibles et sa clé disparaissent avec lui.
func (s *Server) removeNode(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return
	}
	node := r.PathValue("name")
	if err := s.Store.RemoveNode(r.Context(), node); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "machine inconnue, ou principal", http.StatusNotFound)
			return
		}
		s.fail(w, err)
		return
	}
	slog.Info("machine supprimée", "machine", node)
	s.renderNodes(w, r, node)
}
