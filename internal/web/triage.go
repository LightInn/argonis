package web

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// triageCell est la cellule « Suivi » d'un constat.
type triageCell struct {
	TargetID, VulnID, Status, Note string
	Until                          time.Time
	Error                          string
	Remedies                       []store.Remedy // options de remédiation (formulaire seulement)
}

func cellOf(f store.Finding) triageCell {
	return triageCell{TargetID: f.TargetID, VulnID: f.VulnID, Status: f.Status, Note: f.Note, Until: f.Until}
}

// setTriage change le statut d'un constat et renvoie sa cellule mise à jour.
func (s *Server) setTriage(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "formulaire illisible", http.StatusBadRequest)
		return
	}
	c := triageCell{
		TargetID: r.PostForm.Get("target"), VulnID: r.PostForm.Get("vuln"),
		Status: r.PostForm.Get("status"), Note: r.PostForm.Get("note"),
	}
	var until time.Time
	if c.Status == store.StatusPostponed {
		days, err := strconv.Atoi(r.PostForm.Get("days"))
		if err != nil || days < 1 || days > 365 {
			days = 30
		}
		until = time.Now().Add(time.Duration(days) * 24 * time.Hour)
	}
	err := s.Store.SetTriage(r.Context(), c.TargetID, c.VulnID, c.Status, c.Note, until)
	switch {
	case err == nil:
		if c.Status == store.StatusOpen {
			c.Note = ""
		}
		c.Until = until
	case errors.Is(err, store.ErrNote):
		c.Error = "Indiquez pourquoi (gardé dans l'historique)."
	case errors.Is(err, store.ErrInvalid):
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	default:
		s.fail(w, err)
		return
	}
	s.render(w, "partials", "triagecell", c)
}

// setCriticality règle la criticité manuelle d'une cible.
func (s *Server) setCriticality(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return
	}
	if err := s.Store.SetCriticality(r.Context(), r.PathValue("id"), r.FormValue("criticality")); err != nil {
		if errors.Is(err, store.ErrInvalid) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.fail(w, err)
		return
	}
	w.Header().Set("HX-Refresh", "true") // la priorité de tous les constats change
	w.WriteHeader(http.StatusNoContent)
}

// setOrigin indique si une cible est développée par l'utilisateur ou utilisée telle quelle.
func (s *Server) setOrigin(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return
	}
	if err := s.Store.SetOrigin(r.Context(), r.PathValue("id"), r.FormValue("origin")); err != nil {
		if errors.Is(err, store.ErrInvalid) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.fail(w, err)
		return
	}
	w.Header().Set("HX-Refresh", "true") // la pertinence de tous les constats change
	w.WriteHeader(http.StatusNoContent)
}

// setTopology déclare le rôle d'une cible et la coupure qu'elle tolère.
func (s *Server) setTopology(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return
	}
	if err := s.Store.SetTopology(r.Context(), r.PathValue("id"), r.FormValue("role"), r.FormValue("outage")); err != nil {
		if errors.Is(err, store.ErrInvalid) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.fail(w, err)
		return
	}
	w.Header().Set("HX-Refresh", "true") // les options de remédiation changent
	w.WriteHeader(http.StatusNoContent)
}

// triageForm sert le formulaire de suivi d'un constat, chargé à l'ouverture du menu :
// le rendre d'avance pour chaque ligne doublait le poids de la liste.
func (s *Server) triageForm(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	fs, err := s.Store.Findings(r.Context(), store.FindingFilter{TargetID: q.Get("target"), VulnID: q.Get("vuln"), All: true, Limit: 1})
	if err != nil {
		s.fail(w, err)
		return
	}
	if len(fs) == 0 {
		http.Error(w, "constat introuvable", http.StatusNotFound)
		return
	}
	c := cellOf(fs[0])
	details := ""
	if v, err := s.Store.GetVuln(r.Context(), fs[0].VulnID); err == nil {
		details = v.Details
	}
	c.Remedies = fs[0].Remedies(details)
	s.render(w, "partials", "triageform", c)
}
