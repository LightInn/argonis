package web

import (
	"net/http"
	"net/url"
	"time"

	"github.com/LightInn/argonis/internal/settings"
)

// openPRView : ce que le bouton « Ouvrir la PR » affiche après le clic (fragment htmx).
// State : pending (le collecteur travaille), ok, error.
type openPRView struct {
	State     string
	URL       string
	Number    int
	Existing  bool
	Message   string
	StatusURL string // sondage tant que State vaut pending
}

func statusURL(repo, file, name string) string {
	return "/actions/open-pr/status?" + url.Values{"repo": {repo}, "file": {file}, "name": {name}}.Encode()
}

func (s *Server) renderOpenPR(w http.ResponseWriter, v openPRView) {
	s.render(w, "partials", "openpr", v)
}

// openPR dépose la demande d'ouverture d'une PR ; le collecteur, qui détient le jeton d'écriture,
// l'exécute. Rien n'est écrit ici, et tout vient du plan d'action : le formulaire ne désigne que la
// ligne (action, dépôt, fichier).
func (s *Server) openPR(w http.ResponseWriter, r *http.Request) {
	if !guard(w, r) {
		return
	}
	cur, _, err := settings.Snapshot(r.Context(), s.Store, s.Fallback)
	if err != nil {
		s.fail(w, err)
		return
	}
	if ok, why := settings.OpenPRStatus(cur); !ok {
		s.renderOpenPR(w, openPRView{State: stateError, Message: "Impossible : " + why + "."})
		return
	}
	req, err := s.Store.RequestOpenPR(r.Context(), r.FormValue("action"), r.FormValue("repo"), r.FormValue("file"))
	if err != nil {
		s.renderOpenPR(w, openPRView{State: stateError, Message: err.Error()})
		return
	}
	s.renderOpenPR(w, openPRView{State: statusPending, StatusURL: statusURL(req.Repo, req.File, req.Name)})
}

// openPRStatus rend l'état de la dernière demande pour une ligne.
func (s *Server) openPRStatus(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return
	}
	q := r.URL.Query()
	repo, file, name := q.Get("repo"), q.Get("file"), q.Get("name")
	res, ok := s.Store.OpenPRResultFor(r.Context(), repo, file, name)
	if !ok {
		s.renderOpenPR(w, openPRView{State: stateError, Message: "aucune demande en cours pour cette ligne"})
		return
	}
	v := openPRView{State: res.State, URL: res.URL, Number: res.Number, Existing: res.Existing, Message: res.Message}
	if res.State == statusPending {
		v.StatusURL = statusURL(repo, file, name)
		// Une demande restée sans réponse plus de 2 minutes : le collecteur ne tourne sans doute pas.
		if !res.At.IsZero() && time.Since(res.At) > 2*time.Minute {
			v = openPRView{State: stateError, Message: "le collecteur n'a pas répondu : est-il démarré ?"}
		}
	}
	s.renderOpenPR(w, v)
}
