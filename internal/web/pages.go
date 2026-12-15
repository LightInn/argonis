package web

import (
	"net/http"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// overviewData alimente la vue d'ensemble : ce qui est nouveau, ce qui brûle, où.
type overviewData struct {
	Tab          string
	Version      string
	Update       updateData
	NoSelfUpdate bool
	Status       statusData
	Overview     store.Overview
	Silent       []store.Node
	Now          time.Time

	New24   int                 // failles pertinentes apparues depuis 24 h
	New7    int                 // ... depuis 7 jours
	NewList []store.Finding     // les plus pressantes parmi celles des 7 jours
	Risks   []store.ProjectRisk // les cibles les plus menacées
	Worst   *store.ProjectRisk
}

const (
	newWindow  = 7 * 24 * time.Hour
	topNew     = 8
	topProject = 5
)

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ov, err := s.Store.Overview(ctx)
	if err != nil {
		s.fail(w, err)
		return
	}
	st, err := s.statusData(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	nodes, err := s.Store.Nodes(ctx)
	if err != nil {
		s.fail(w, err)
		return
	}
	upd, err := s.updateData(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	fs, err := s.Store.Findings(ctx, store.FindingFilter{Relevance: "relevant", Limit: 5000})
	if err != nil {
		s.fail(w, err)
		return
	}
	now := time.Now()
	d := overviewData{Tab: "overview", Version: s.Version, Update: upd, NoSelfUpdate: s.NoSelfUpdate, Status: st, Overview: ov, Now: now}
	for _, n := range nodes {
		if n.Silent(now) {
			d.Silent = append(d.Silent, n)
		}
	}
	d.New24 = store.DistinctVulns(store.NewSince(fs, now.Add(-24*time.Hour)))
	week := store.NewSince(fs, now.Add(-newWindow))
	d.New7 = store.DistinctVulns(week)
	d.NewList = week[:min(len(week), topNew)]
	d.Risks = store.RiskRanking(fs)
	if len(d.Risks) > 0 {
		d.Worst = &d.Risks[0]
		d.Risks = d.Risks[:min(len(d.Risks), topProject)]
	}
	s.render(w, "index", "layout", d)
}

type projetsData struct {
	Tab      string
	Version  string
	Overview store.Overview
	Groups   []targetGroup
	Now      time.Time
}

func (s *Server) projets(w http.ResponseWriter, r *http.Request) {
	ov, err := s.Store.Overview(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, "projets", "layout", projetsData{Tab: "projets", Version: s.Version, Overview: ov, Groups: groupTargets(ov.Targets), Now: time.Now()})
}

type faillesData struct {
	Tab      string
	Version  string
	Overview store.Overview
	Resolved []store.Resolved
	Filter   store.FindingFilter
	Findings []store.Finding
	Now      time.Time
}

func (s *Server) failles(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ov, err := s.Store.Overview(ctx)
	if err != nil {
		s.fail(w, err)
		return
	}
	f := filterFrom(r.URL.Query())
	fs, err := s.Store.Findings(ctx, f)
	if err != nil {
		s.fail(w, err)
		return
	}
	resolved, err := s.Store.ResolvedTriage(ctx)
	if err != nil {
		s.fail(w, err)
		return
	}
	d := faillesData{Tab: "failles", Version: s.Version, Overview: ov, Resolved: resolved, Filter: f, Findings: fs, Now: time.Now()}
	s.render(w, "failles", "layout", d)
}

// settingsPanelGet rafraîchit un panneau (suivi d'un message d'essai en attente).
func (s *Server) settingsPanelGet(w http.ResponseWriter, r *http.Request) {
	s.settingsPanel(w, r, r.URL.Query().Get("tab"), "", nil)
}
