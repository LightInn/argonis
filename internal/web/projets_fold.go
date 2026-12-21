package web

import (
	"maps"
	"net/http"
	"net/url"
	"slices"

	"github.com/LightInn/argonis/internal/store"
)

// Projets à l'échelle d'un parc de travail (des dizaines de machines, des centaines de
// cibles) : la page ne rend d'emblée que ce qui sert à choisir où agir, la vue de flotte et
// une ligne par dossier et par groupe ; les cibles d'un groupe se chargent quand on l'ouvre.

// foldAt : au-delà de ce nombre de cibles (réplicas fusionnés), chaque groupe de Projets ne
// montre que sa ligne et charge ses cibles à l'ouverture (/projets/groupe). À 600 cibles, la
// page entière pesait 450 Ko pour 11 Mo alloués, et ses groupes urgents ouverts la rendaient
// longue de plusieurs dizaines d'écrans.
const foldAt = 200

// fleetShown : lignes de la vue de flotte montrées d'emblée, les plus pressantes ; les autres
// machines se replient.
const fleetShown = 8

// paramGroup, paramKind, paramIn : le groupe à charger (titre et sorte : un projet peut
// s'appeler « Machines » comme le groupe des machines) et, quand la page range par dossier,
// son dossier.
const (
	paramGroup = "g"
	paramKind  = "k"
	paramIn    = "f"
)

// fold : au-delà de foldAt cibles, chaque groupe se charge à l'ouverture. L'adresse reprend
// le dossier et l'étiquette de la page, pour que le groupe chargé soit celui affiché.
func (d *projetsData) fold() {
	if d.Targets <= foldAt {
		return
	}
	base := url.Values{paramFolder: {d.Folder}, paramLabel: {d.Label}}
	lazy := func(g *projectGroup, in []string) {
		q := maps.Clone(base)
		q[paramGroup], q[paramKind] = []string{g.Title}, []string{g.Kind}
		if in != nil {
			q[paramIn] = in
		}
		g.Lazy = "/projets/groupe?" + q.Encode()
	}
	for i := range d.Groups {
		lazy(&d.Groups[i], nil)
	}
	for i := range d.Folders {
		for j := range d.Folders[i].Groups {
			lazy(&d.Folders[i].Groups[j], []string{d.Folders[i].Name})
		}
	}
}

// projetsGroupe : les cibles d'un groupe replié de Projets, chargées à son ouverture.
func (s *Server) projetsGroupe(w http.ResponseWriter, r *http.Request) {
	key := s.pageKey(r)
	if s.serveCached(w, r, key) {
		return
	}
	ctx := r.Context()
	ov, err := s.Store.Overview(ctx)
	if err != nil {
		s.fail(w, err)
		return
	}
	plan, err := s.Store.Actions(ctx, "", "")
	if err != nil {
		s.fail(w, err)
		return
	}
	rows := store.MergeReplicas(ov.Targets) // une copie : on peut en retirer des cibles
	q := r.URL.Query()
	in, inFolder, title, kind := q.Get(paramIn), q.Has(paramIn), q.Get(paramGroup), q.Get(paramKind)
	rows = slices.DeleteFunc(rows, func(t store.TargetSummary) bool {
		g, k := groupOf(&t)
		return g != title || k != kind || (inFolder && t.Folder != in)
	})
	groups := groupTargets(rows)
	i := slices.IndexFunc(groups, func(g targetGroup) bool { return g.Title == title && g.Kind == kind })
	if i < 0 { // renommé, vidé ou rangé ailleurs depuis l'affichage
		s.render(w, pageProjets, "pgroup-gone", nil)
		return
	}
	g := projectGroups(groups[i:i+1], plan.Actions)[0]
	folders, err := s.Store.Folders(ctx, store.ScopeOf(ctx))
	if err != nil {
		s.fail(w, err)
		return
	}
	g.Place.Show = len(folders) > 0
	s.renderCached(w, r, key, pageProjets, "pgroup-body", g)
}
