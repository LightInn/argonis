package web

import (
	"context"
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
	// Group : les constats de la même faille sur le même paquet dans le même projet, et la
	// décision qu'Argonis propose (formulaire seulement).
	Group store.TriageGroup
}

func cellOf(f store.Finding) triageCell {
	return triageCell{TargetID: f.TargetID, VulnID: f.VulnID, Status: f.Status, Note: f.Note, Until: f.Until}
}

// badDays : une durée de report hors de 1 à 365 jours (le formulaire n'en propose que trois ;
// une autre valeur vient d'une requête faite à la main).
const badDays = "Durée du report invalide : de 1 à 365 jours. Rien n'est enregistré."

var errBadDays = errors.New("durée du report invalide")

// postponeUntil : la fin d'un report de days jours à partir de now ; 30 jours sans durée. ok
// faux pour une durée illisible ou hors de 1 à 365 jours : elle est refusée, pas remplacée.
func postponeUntil(days string, now time.Time) (time.Time, bool) {
	n := 30
	if days != "" {
		var err error
		if n, err = strconv.Atoi(days); err != nil || n < 1 || n > 365 {
			return time.Time{}, false
		}
	}
	return now.Add(time.Duration(n) * 24 * time.Hour), true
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
		var ok bool
		if until, ok = postponeUntil(r.PostForm.Get("days"), time.Now()); !ok {
			c.Error = badDays
			s.render(w, "partials", "triagecell", c)
			return
		}
	}
	var err error
	if scope := r.PostForm.Get("group"); scope != "" {
		set := s.Store.SetTriageGroup
		if scope == "all" {
			set = s.Store.SetTriageEverywhere
		}
		var g store.TriageGroup
		if g, err = set(actorOf(r.Context()), c.TargetID, c.VulnID, c.Status, c.Note, until); err == nil && g.Findings > 1 {
			// Les autres lignes du groupe changent aussi : la page se recharge.
			w.Header().Set("HX-Refresh", "true")
		}
	} else {
		err = s.Store.SetTriage(actorOf(r.Context()), c.TargetID, c.VulnID, c.Status, c.Note, until)
	}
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

// setActionDecision enregistre une décision sur un geste entier (en cours, reporté, risque
// accepté, ou retirée) puis fait recharger la page : le geste change de section. Une raison
// manquante ou un geste disparu s'affiche sous le formulaire.
func (s *Server) setActionDecision(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "formulaire illisible", http.StatusBadRequest)
		return
	}
	status := r.PostForm.Get("status")
	var until time.Time
	var err error
	if status == store.StatusPostponed {
		var ok bool
		if until, ok = postponeUntil(r.PostForm.Get("days"), time.Now()); !ok {
			err = errBadDays
		}
	}
	if err == nil {
		_, err = s.Store.SetActionDecision(actorOf(r.Context()), r.PostForm.Get("action"), status, r.PostForm.Get("note"), until)
	}
	var msg string
	switch {
	case errors.Is(err, errBadDays):
		msg = badDays
	case err == nil:
		w.Header().Set("HX-Refresh", "true")
		w.WriteHeader(http.StatusNoContent)
		return
	case errors.Is(err, store.ErrNote):
		msg = "Indiquez pourquoi (gardé dans l'historique)."
	case errors.Is(err, store.ErrNoAction):
		msg = "Ce geste n'est plus dans le plan : rechargez la page."
	case errors.Is(err, store.ErrInvalid):
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	default:
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(msg))
}

// setExposure pose (exposed=0, raison requise) ou retire (exposed=1) la décision « cette cible
// n'est pas exposée », puis fait recharger la page. Une raison manquante s'affiche sous le
// formulaire.
func (s *Server) setExposure(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "formulaire illisible", http.StatusBadRequest)
		return
	}
	err := s.Store.SetExposureDecision(r.Context(), r.PathValue("id"), r.PostForm.Get("exposed") == "1", r.PostForm.Get("note"))
	switch {
	case err == nil:
		w.Header().Set("HX-Refresh", "true")
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, store.ErrNote):
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("Indiquez pourquoi (gardé dans l'historique)."))
	case errors.Is(err, store.ErrInvalid):
		http.Error(w, err.Error(), http.StatusBadRequest)
	default:
		s.fail(w, err)
	}
}

// setCriticality règle la criticité manuelle d'une cible : la priorité de tous ses constats change.
func (s *Server) setCriticality(w http.ResponseWriter, r *http.Request) {
	s.setTarget(w, r, s.Store.SetCriticality, "criticality")
}

// setOrigin indique si une cible est développée par l'utilisateur ou utilisée telle quelle :
// la pertinence de tous ses constats change.
func (s *Server) setOrigin(w http.ResponseWriter, r *http.Request) {
	s.setTarget(w, r, s.Store.SetOrigin, "origin")
}

// setTarget enregistre un réglage d'une cible puis fait recharger la page, dont tous les
// constats changent.
func (s *Server) setTarget(w http.ResponseWriter, r *http.Request, set func(ctx context.Context, id, value string) error, field string) {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return
	}
	if err := set(r.Context(), r.PathValue("id"), r.FormValue(field)); err != nil {
		if errors.Is(err, store.ErrInvalid) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.fail(w, err)
		return
	}
	w.Header().Set("HX-Refresh", "true")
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
	if v, err := s.Store.GetVuln(r.Context(), store.ScopeOf(r.Context()), fs[0].VulnID); err == nil {
		details = v.Details
	}
	c.Remedies = fs[0].Remedies(details)
	if g, err := s.Store.TriageGroupOf(r.Context(), c.TargetID, c.VulnID); err == nil {
		c.Group = g
		if c.Status == store.StatusOpen && c.Note == "" && g.Status != "" {
			c.Status, c.Note = g.Status, g.Note // proposé, pas enregistré
		}
	}
	s.render(w, "partials", "triageform", c)
}
