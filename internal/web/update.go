package web

import (
	"net/http"
	"time"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/update"
)

type updateData struct {
	Version   string
	Latest    string // dernière version connue, "" si jamais vérifiée
	Available bool
	Running   bool
	Error     string
	Checked   time.Time
	Checking  bool // vérification demandée, pas encore faite par le collecteur
}

func (s *Server) updateData(r *http.Request) (updateData, error) {
	ctx := r.Context()
	d := updateData{Version: s.Version}
	var err error
	if d.Latest, err = s.Store.Meta(ctx, store.MetaUpdateLatest); err != nil {
		return d, err
	}
	state, _ := s.Store.Meta(ctx, store.MetaUpdateState)
	msg, _ := s.Store.Meta(ctx, store.MetaUpdateMessage)
	at, _ := s.Store.Meta(ctx, store.MetaUpdateCheckedAt)
	d.Checked, _ = time.Parse(time.RFC3339, at)
	d.Running = state == "running"
	req, _ := s.Store.Meta(ctx, store.MetaUpdateCheckReq)
	d.Checking = req != ""
	if state == "error" {
		d.Error = msg
	}
	d.Available = d.Latest != "" && update.Newer(s.Version, d.Latest)
	return d, nil
}

func (s *Server) updateStatus(w http.ResponseWriter, r *http.Request) {
	d, err := s.updateData(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	// Une fois la mise à jour terminée (le service a redémarré), on recharge la page.
	// Après une vérification, la boîte suffit : elle se redessine d'elle-même.
	if r.URL.Query().Get("was") == "busy" && !d.Running {
		w.Header().Set("HX-Refresh", "true")
	}
	s.render(w, "partials", "updatebox", d)
}

// requestUpdate dépose la demande ; c'est le collecteur (root) qui lance la mise à jour,
// le dashboard n'a pas les droits de remplacer le binaire.
func (s *Server) requestUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return
	}
	ctx := r.Context()
	if err := s.Store.SetMeta(ctx, store.MetaUpdateState, "running"); err != nil {
		s.fail(w, err)
		return
	}
	_ = s.Store.SetMeta(ctx, store.MetaUpdateMessage, "")
	if err := s.Store.SetMeta(ctx, store.MetaUpdateRequest, time.Now().UTC().Format(time.RFC3339)); err != nil {
		s.fail(w, err)
		return
	}
	d, err := s.updateData(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	d.Running = true
	s.render(w, "partials", "updatebox", d)
}

// requestUpdateCheck demande au collecteur de vérifier tout de suite la dernière version
// publiée, sans attendre la vérification périodique.
func (s *Server) requestUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return
	}
	if err := s.Store.SetMeta(r.Context(), store.MetaUpdateCheckReq, time.Now().UTC().Format(time.RFC3339)); err != nil {
		s.fail(w, err)
		return
	}
	d, err := s.updateData(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, "partials", "updatebox", d)
}
