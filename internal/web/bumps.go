package web

import (
	"net/http"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

type bumpsData struct {
	Tab     string
	Version string
	Bumps   []store.Bump
	Rows    []store.Bump // les montées que l'adresse demande, dans l'ordre demandé
	Checked time.Time
	State   string
	Message string
	Ignored bool
	List    gridView
}

func (s *Server) bumpsPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	withIgnored := r.URL.Query().Get("ignored") == "1"
	bs, err := s.Store.Bumps(ctx, withIgnored)
	if err != nil {
		s.fail(w, err)
		return
	}
	d := bumpsData{Tab: "bumps", Version: s.Version, Bumps: bs, Ignored: withIgnored}
	at, _ := s.Store.Meta(ctx, store.MetaBumpCheckedAt)
	d.Checked, _ = time.Parse(time.RFC3339, at)
	d.State, _ = s.Store.Meta(ctx, store.MetaBumpState)
	d.Message, _ = s.Store.Meta(ctx, store.MetaBumpMessage)
	canonicalURL(w, r, bumpParams, bumpSchema(nil).Parse, bumpLegacy)
	d.List, d.Rows = bumpList(listQuery(ctx, r.URL.Query(), bumpParams), bs)
	s.render(w, "bumps", "layout", d)
}

// requestBumpCheck demande une nouvelle vérification ; le collecteur la mène.
func (s *Server) requestBumpCheck(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return
	}
	if err := s.Store.SetMeta(r.Context(), store.MetaBumpRequest, time.Now().UTC().Format(time.RFC3339)); err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("HX-Refresh", "true")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) ignoreBump(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return
	}
	if err := s.Store.SetBumpIgnored(r.Context(), r.FormValue("id"), r.FormValue("ignored") == "1"); err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("HX-Refresh", "true")
	w.WriteHeader(http.StatusNoContent)
}
