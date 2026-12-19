package web

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/store"
)

// overviewData alimente la vue d'ensemble : ce qu'il y a à faire, pas la liste des failles.
type overviewData struct {
	Tab          string
	Version      string
	Update       updateData
	NoSelfUpdate bool
	Status       statusData
	Overview     store.Overview
	Silent       []store.Node
	Now          time.Time

	Plan   store.ActionPlan
	Ready  []store.Action // PR prêtes à fusionner (ouvertes, CI vert, sans conflit) : un clic, avant le reste
	Now1   []store.Action // à faire maintenant (urgentes)
	Groups []actionGroup  // le reste, par projet
	Map    string         // scène des metasquares (JSON)

	Patches []store.PatchEvent // correctifs devenus disponibles ces 7 derniers jours

	// Les dessins d'Atlas (static/atlas.js), chacun doublé d'un texte dans la page.
	Next     []store.Action // les gestes suivants, en bref (le plan complet est sur /correctifs)
	More     int            // gestes non montrés ici
	Ring     string
	Relief   reliefData
	Line     string
	History  store.HistoryStats
	FixSteps string
}

type actionGroup struct {
	Project string
	Actions []store.Action
	Fixes   int
}

// groupActions range les actions non urgentes par projet, le projet le plus chargé d'abord.
func groupActions(as []store.Action) []actionGroup {
	idx := map[string]int{}
	var gs []actionGroup
	for _, a := range as {
		i, ok := idx[a.Project]
		if !ok {
			i = len(gs)
			idx[a.Project] = i
			gs = append(gs, actionGroup{Project: a.Project})
		}
		gs[i].Actions = append(gs[i].Actions, a)
		gs[i].Fixes += a.Fixes
	}
	return gs
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	// D'abord ce qui bouge sans toucher aux constats (analyse en cours, machines, mise à
	// jour) : peu coûteux, et ça entre dans la clé du cache de la page.
	d, err := s.overviewHead(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	key := s.pageKey(r)
	if key != "" {
		key += "|" + volatileKey(d.Status, d.Update, d.Silent) + fmt.Sprintf("|p%d", len(d.Patches))
		if len(d.Patches) > 0 {
			key += d.Patches[0].At.Format(time.RFC3339Nano)
		}
	}
	if s.serveCached(w, r, key) {
		return
	}
	if d.Overview, err = s.Store.Overview(ctx); err != nil {
		s.fail(w, err)
		return
	}
	if d.Plan, err = s.Store.Actions(ctx, "", ""); err != nil {
		s.fail(w, err)
		return
	}
	d.sortActions()
	if err := s.overviewScenes(r, &d); err != nil {
		s.fail(w, err)
		return
	}
	s.renderCached(w, r, key, "index", "layout", d)
}

// overviewHead lit ce qui change sans que les constats changent : état des analyses,
// machines silencieuses, mise à jour, journal des correctifs.
func (s *Server) overviewHead(r *http.Request) (overviewData, error) {
	ctx := r.Context()
	d := overviewData{Tab: "overview", Version: s.Version, NoSelfUpdate: s.NoSelfUpdate, Now: time.Now()}
	var err error
	if d.Status, err = s.statusData(r); err != nil {
		return d, err
	}
	nodes, err := s.Store.Nodes(ctx)
	if err != nil {
		return d, err
	}
	if d.Update, err = s.updateData(r); err != nil {
		return d, err
	}
	d.Update.Restart = false // le bouton vit dans les réglages ; ici, seulement si le service est en retard
	for _, n := range nodes {
		if n.Silent(d.Now) {
			d.Silent = append(d.Silent, n)
		}
	}
	d.Patches, err = s.Store.PatchLog(ctx, d.Now.Add(-store.PatchKeep))
	return d, err
}

// sortActions range le plan : prêtes à fusionner, urgentes (trois au plus), puis les
// suivantes, regroupées.
func (d *overviewData) sortActions() {
	var rest []store.Action
	for _, a := range d.Plan.Actions {
		switch {
		case a.ReadyToMerge():
			d.Ready = append(d.Ready, a) // déjà trié par priorité de ce qu'elles corrigent
		case a.Urgent:
			d.Now1 = append(d.Now1, a)
		default:
			rest = append(rest, a)
		}
	}
	d.Groups = groupActions(rest)
	d.Next = rest[:min(len(rest), 6)]
	d.More = len(rest) - len(d.Next)
	if len(d.Now1) > 3 {
		d.More += len(d.Now1) - 3
		d.Now1 = d.Now1[:3]
	}
}

// overviewScenes prépare les illustrations : carte, anneau, relief, courbe, marches.
func (s *Server) overviewScenes(r *http.Request, d *overviewData) error {
	d.Map = mapScene(d.Overview.Targets, d.Plan.Actions)
	d.Ring = ringScene(d.Overview.Relevant, "pertinentes", 168)
	fs, err := s.relevantFindings(r)
	if err != nil {
		return err
	}
	d.Relief = reliefOf(fs)
	if d.History, err = s.Store.HistoryStats(r.Context(), historyDays, time.Local); err != nil {
		return err
	}
	d.Line = lineScene(d.History.Days)
	ratio := 0.0
	if d.Plan.Open > 0 {
		ratio = float64(d.Plan.Fixable) / float64(d.Plan.Open)
	}
	d.FixSteps = stepsScene(ratio, 1)
	return nil
}

// volatileKey résume ce qui, sur la vue d'ensemble, change sans que les constats changent.
func volatileKey(st statusData, upd updateData, silent []store.Node) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%v%v", st.Running, st.Pending)
	if st.Last != nil {
		fmt.Fprintf(&b, "|%d%s%s%s", st.Last.ID, st.Last.Status, st.Last.FinishedAt, st.Last.Message)
	}
	if st.Run != nil {
		fmt.Fprintf(&b, "|%s%s%d%v%v", st.Run.Label, st.Run.Detail, st.Run.Overall, st.Run.Elapsed, st.Run.Quiet)
	}
	fmt.Fprintf(&b, "|%+v", upd)
	for _, n := range silent {
		fmt.Fprintf(&b, "|%s%s", n.Name, n.LastSeen)
	}
	return b.String()
}

type projetsData struct {
	Tab      string
	Version  string
	Overview store.Overview
	Groups   []targetGroup
	Now      time.Time
	Map      string
	Ring     string
}

func (s *Server) projets(w http.ResponseWriter, r *http.Request) {
	key := s.pageKey(r)
	if s.serveCached(w, r, key) {
		return
	}
	ov, err := s.Store.Overview(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	plan, err := s.Store.Actions(r.Context(), "", "")
	if err != nil {
		s.fail(w, err)
		return
	}
	s.renderCached(w, r, key, pageProjets, "layout", projetsData{
		Tab: pageProjets, Version: s.Version, Overview: ov, Groups: groupTargets(ov.Targets), Now: time.Now(),
		Map: mapScene(ov.Targets, plan.Actions), Ring: ringScene(ov.Relevant, "pertinentes", 148),
	})
}

type faillesData struct {
	Tab      string
	Version  string
	Overview store.Overview
	Resolved []store.Resolved
	Filter   store.FindingFilter
	Findings []store.Finding
	More     string
	Now      time.Time

	Waffle   string        // gaufre fusionnée : une case par faille pertinente, par famille
	Families []waffleGroup // son équivalent en texte
	Per      int           // failles par case
	Fused    string        // les gravités bout à bout
}

func (s *Server) failles(w http.ResponseWriter, r *http.Request) {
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
	q := r.URL.Query()
	f := filterFrom(q)
	fs, more, err := s.findingsPage(r, f, q)
	if err != nil {
		s.fail(w, err)
		return
	}
	resolved, err := s.Store.ResolvedTriage(ctx)
	if err != nil {
		s.fail(w, err)
		return
	}
	d := faillesData{Tab: pageFailles, Version: s.Version, Overview: ov, Resolved: resolved, Filter: f, Findings: fs, More: more, Now: time.Now()}
	all, err := s.relevantFindings(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	d.Waffle, d.Families, d.Per = waffleOf(all, 480)
	d.Fused = fusedScene(ov.Relevant, 0, false)
	s.renderCached(w, r, key, pageFailles, "layout", d)
}

// settingsPanelGet rafraîchit un panneau (suivi d'un message d'essai en attente).
func (s *Server) settingsPanelGet(w http.ResponseWriter, r *http.Request) {
	s.settingsPanel(w, r, r.URL.Query().Get("tab"), "", nil)
}

type veilleData struct {
	Tab, Version string
	Feeds        map[string]store.Feed
	Matched      []store.Announcement // pré-annonces qui citent l'inventaire
	Latest       []store.Announcement // dernières entrées des flux
	NoCVE        []store.Finding      // avis sans CVE (GitHub, éditeurs) touchant l'inventaire
	Now          time.Time
}

// veille montre ce qui est annoncé avant d'être une faille complète : pré-annonces des
// flux RSS / Atom et avis sans numéro CVE.
func (s *Server) veille(w http.ResponseWriter, r *http.Request) {
	key := s.pageKey(r)
	if s.serveCached(w, r, key) {
		return
	}
	ctx := r.Context()
	d := veilleData{Tab: pageVeille, Version: s.Version, Now: time.Now()}
	var err error
	if d.Feeds, err = s.Store.Feeds(ctx); err != nil {
		s.fail(w, err)
		return
	}
	if d.Matched, err = s.Store.Announcements(ctx, true, 50); err != nil {
		s.fail(w, err)
		return
	}
	if d.Latest, err = s.Store.Announcements(ctx, false, 30); err != nil {
		s.fail(w, err)
		return
	}
	fs, err := s.Store.FindingRefs(ctx, store.FindingFilter{Relevance: relevance.Relevant, Limit: 5000})
	if err != nil {
		s.fail(w, err)
		return
	}
	for _, f := range fs {
		if len(f.CVEs) == 0 && len(d.NoCVE) < 50 {
			d.NoCVE = append(d.NoCVE, *f)
		}
	}
	s.renderCached(w, r, key, pageVeille, "layout", d)
}
