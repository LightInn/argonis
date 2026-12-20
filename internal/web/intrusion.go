package web

import (
	"cmp"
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

type intrusionReason struct{ Check, Label, Reason string }

// checkLabels nomme les contrôles pour la page.
var checkLabels = map[string]string{
	"comptes": "comptes et groupes", "cles-ssh": "clés SSH", "cron": "tâches planifiées", "systemd": "unités systemd",
	"demarrage": "fichiers de démarrage", "ports": "ports en écoute", "connexions-ssh": "connexions SSH",
}

func checkLabel(id string) string {
	if l, ok := checkLabels[id]; ok {
		return l
	}
	return id
}

type intrusionSignalView struct {
	store.IntrusionSignal

	StatusLabel string
}

type intrusionMachine struct {
	store.IntrusionNode

	Cost         string
	Entries      []store.BaselineEntry // toute la référence en attente : c'est elle que l'on valide
	Review       []store.BaselineEntry // ce qui mérite un regard
	ReviewRows   []reviewRow           // Review, les lignes de même contrôle et même raison regroupées
	Expected     []store.BaselineEntry // démontrablement d'origine, replié
	Digest       string                // empreinte de la liste affichée, renvoyée à la validation
	Signals      []intrusionSignalView
	Active       int // signaux ouverts ou en cours : à regarder
	Impossibles  []intrusionReason
	Unavailables []intrusionReason // contrôles indisponibles ici : n'empêchent pas de dire la machine saine
	Clean        bool
	Stale        bool   // dernier passage plus vieux que 36 h
	Unverified   bool   // jamais contrôlée, passage raté, incomplet, impossible ou trop ancien
	Why          string // si non vérifiée : pourquoi, en une ligne
}

type intrusionData struct {
	Tab      string
	Version  string
	Machines []intrusionMachine
	Closed   bool
	// L'information principale, dans cet ordre : signaux à regarder, références à valider,
	// machines non vérifiées ; sinon, rien d'anormal.
	Active, Pending, Unverified int
	LastAt                      time.Time // passage le plus récent, toutes machines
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
		d.Active += m.Active
		if m.Baseline && !m.Validated {
			d.Pending++
		}
		if m.Unverified {
			d.Unverified++
		}
		if m.LastRun != nil && m.LastRun.FinishedAt.After(d.LastAt) {
			d.LastAt = m.LastRun.FinishedAt
		}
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
		m.Review, m.Expected = store.SplitPending(m.Entries)
		m.ReviewRows = groupReview(m.Review)
	}
	for _, g := range sigs {
		if g.Node == n.Node {
			m.Signals = append(m.Signals, intrusionSignalView{g, statusLabels[g.Status]})
			if !g.Closed && (g.Status == store.StatusOpen || g.Status == "in_progress") {
				m.Active++
			}
		}
	}
	r := n.LastRun
	if r == nil {
		m.Unverified, m.Why = true, "jamais contrôlée"
		return m, nil
	}
	m.lastRun(r)
	m.Clean = !m.Unverified && n.Validated && m.Active == 0
	return m, nil
}

// lastRun décrit le dernier passage : son coût, ses contrôles impossibles ou indisponibles,
// et s'il permet de dire la machine vérifiée.
func (m *intrusionMachine) lastRun(r *store.IntrusionRun) {
	m.Cost = fmt.Sprintf("%d fichiers, %s lus, %d ms de CPU, en %s", r.Files, humanBytes(r.Bytes), r.CPUms,
		r.FinishedAt.Sub(r.StartedAt).Round(time.Second))
	m.Impossibles, m.Unavailables = reasons(r.Unreadable), reasons(r.Unavailable)
	m.Stale = time.Since(r.FinishedAt) > 36*time.Hour
	m.Unverified = m.Stale || !r.OK || r.Incomplete || len(r.Unreadable) > 0
	m.Why = unverifiedWhy(m, r)
}

// unverifiedWhy dit en une ligne ce qui empêche de dire la machine vérifiée (vide sinon).
func unverifiedWhy(m *intrusionMachine, r *store.IntrusionRun) string {
	switch {
	case !r.OK:
		return cmp.Or(r.Message, "le dernier passage a échoué")
	case m.Stale:
		return "dernier contrôle " + ago(r.FinishedAt) + " : trop ancien"
	case len(m.Impossibles) > 0:
		i := m.Impossibles[0]
		why := "contrôle des " + i.Label + " impossible : " + i.Reason
		if n := len(m.Impossibles) - 1; n > 0 {
			why += fmt.Sprintf(" (et %d autre%s)", n, map[bool]string{true: "s"}[n > 1])
		}
		return why
	case r.Incomplete:
		return "passage incomplet (budget de temps épuisé) : repris au suivant"
	}
	return ""
}

func reasons(by map[string]string) []intrusionReason {
	out := make([]intrusionReason, 0, len(by))
	for check, why := range by {
		out = append(out, intrusionReason{check, checkLabel(check), why})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Check < out[j].Check })
	return out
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

// reviewRow est une ligne à relire : un élément, ou plusieurs de même contrôle et même raison
// (les groupes où l'installation met le premier compte, les fichiers common-* de PAM…), qui
// se relisent d'un coup.
type reviewRow struct {
	Title  string
	Reason string
	Count  int
}

// groupReview regroupe les éléments consécutifs de même contrôle et même raison ; le titre
// garde le début commun des titres et énumère le reste.
func groupReview(entries []store.BaselineEntry) []reviewRow {
	var rows []reviewRow
	for i := 0; i < len(entries); {
		j := i + 1
		for j < len(entries) && entries[j].Check == entries[i].Check && entries[j].Reason == entries[i].Reason {
			j++
		}
		titles := make([]string, 0, j-i)
		for _, e := range entries[i:j] {
			titles = append(titles, e.Title)
		}
		rows = append(rows, reviewRow{Title: joinTitles(titles), Reason: entries[i].Reason, Count: j - i})
		i = j
	}
	return rows
}

// joinTitles : « Groupe audio », « Groupe cdrom » → « Groupe audio, cdrom ». Le début commun
// est coupé après une espace ou une barre oblique, pour ne jamais couper un mot.
func joinTitles(titles []string) string {
	if len(titles) == 1 {
		return titles[0]
	}
	prefix := titles[0]
	for _, t := range titles[1:] {
		n := 0
		for n < len(prefix) && n < len(t) && prefix[n] == t[n] {
			n++
		}
		prefix = prefix[:n]
	}
	prefix = prefix[:strings.LastIndexAny(prefix, " /")+1]
	rest := make([]string, len(titles))
	for i, t := range titles {
		rest[i] = t[len(prefix):]
	}
	return prefix + strings.Join(rest, ", ")
}
