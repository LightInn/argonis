package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

type intrusionReason struct{ Check, Reason string }

type intrusionSignalView struct {
	store.IntrusionSignal

	StatusLabel string
}

type intrusionMachine struct {
	store.IntrusionNode

	Cost        string
	Entries     []store.BaselineEntry
	Digest      string // empreinte de la liste affichée, renvoyée à la validation
	Signals     []intrusionSignalView
	Impossibles []intrusionReason
	Clean       bool
	Stale       bool // dernier passage plus vieux que 36 h
}

type intrusionData struct {
	Tab      string
	Version  string
	Machines []intrusionMachine
	Closed   bool
}

var statusLabels = map[string]string{"open": "ouvert", "in_progress": "en cours", "accepted": "risque accepté", "false_positive": "faux positif"}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f Mio", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f Kio", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d o", n)
}

func (s *Server) intrusionsPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	closed := r.URL.Query().Get("closed") == "1"
	nodes, err := s.Store.IntrusionNodes(ctx)
	if err != nil {
		s.fail(w, err)
		return
	}
	sigs, err := s.Store.IntrusionSignals(ctx, "", closed)
	if err != nil {
		s.fail(w, err)
		return
	}
	d := intrusionData{Tab: pageIntrusions, Version: s.Version, Closed: closed}
	for _, n := range nodes {
		m, err := s.intrusionMachine(ctx, n, sigs)
		if err != nil {
			s.fail(w, err)
			return
		}
		d.Machines = append(d.Machines, m)
	}
	s.render(w, pageIntrusions, "layout", d)
}

// intrusionMachine décrit une machine : ce que sa référence contient tant qu'elle n'est pas
// validée, ses signaux, son dernier passage et s'il permet de la dire saine.
func (s *Server) intrusionMachine(ctx context.Context, n store.IntrusionNode, sigs []store.IntrusionSignal) (intrusionMachine, error) {
	m := intrusionMachine{IntrusionNode: n}
	if !n.Validated {
		var err error
		if m.Entries, err = s.Store.PendingBaseline(ctx, n.Node); err != nil {
			return m, err
		}
		m.Digest = store.PendingDigest(m.Entries)
	}
	for _, g := range sigs {
		if g.Node == n.Node {
			m.Signals = append(m.Signals, intrusionSignalView{g, statusLabels[g.Status]})
		}
	}
	r := n.LastRun
	if r == nil {
		return m, nil
	}
	m.Cost = fmt.Sprintf("%d fichiers, %s lus, %d ms de CPU, en %s", r.Files, humanBytes(r.Bytes), r.CPUms,
		r.FinishedAt.Sub(r.StartedAt).Round(time.Second))
	for check, why := range r.Unreadable {
		m.Impossibles = append(m.Impossibles, intrusionReason{check, why})
	}
	sort.Slice(m.Impossibles, func(i, j int) bool { return m.Impossibles[i].Check < m.Impossibles[j].Check })
	m.Stale = time.Since(r.FinishedAt) > 36*time.Hour
	m.Clean = !m.Stale && r.OK && !r.Incomplete && len(r.Unreadable) == 0 && n.Validated && len(m.Signals) == 0
	return m, nil
}

func hxOnly(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return false
	}
	return true
}

func refreshed(w http.ResponseWriter) {
	w.Header().Set("HX-Refresh", "true")
	w.WriteHeader(http.StatusNoContent)
}

// requestIntrusionCheck dépose la demande : le collecteur (seul à pouvoir lire les machines) la prend.
func (s *Server) requestIntrusionCheck(w http.ResponseWriter, r *http.Request) {
	if !hxOnly(w, r) {
		return
	}
	if err := s.Store.SetMeta(r.Context(), store.MetaIntrusionRequest, time.Now().UTC().Format(time.RFC3339)); err != nil {
		s.fail(w, err)
		return
	}
	refreshed(w)
}

func (s *Server) validateIntrusion(w http.ResponseWriter, r *http.Request) {
	if !hxOnly(w, r) {
		return
	}
	node := strings.TrimSpace(r.FormValue("node"))
	if node == "" {
		http.Error(w, "machine manquante", http.StatusBadRequest)
		return
	}
	digest := strings.TrimSpace(r.FormValue("digest"))
	if digest == "" {
		http.Error(w, "empreinte de la liste manquante", http.StatusBadRequest)
		return
	}
	if err := s.Store.ValidateIntrusionBaseline(r.Context(), node, digest, time.Now()); errors.Is(err, store.ErrStale) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	} else if err != nil {
		s.fail(w, err)
		return
	}
	refreshed(w)
}

func (s *Server) triageIntrusion(w http.ResponseWriter, r *http.Request) {
	if !hxOnly(w, r) {
		return
	}
	id, err := strconv.ParseInt(r.FormValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "signal inconnu", http.StatusBadRequest)
		return
	}
	note := strings.TrimSpace(r.FormValue("note"))
	if len(note) > 500 {
		note = note[:500]
	}
	if err := s.Store.TriageIntrusion(r.Context(), id, r.FormValue("status"), note, time.Now()); err != nil {
		if errors.Is(err, store.ErrInvalid) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.fail(w, err)
		return
	}
	refreshed(w)
}
