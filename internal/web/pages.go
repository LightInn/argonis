package web

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/web/grid"
)

// overviewData alimente la vue d'ensemble : ce qu'il y a à faire, pas la liste des failles.
type overviewData struct {
	scope

	Tab          string
	Version      string
	Update       updateData
	NoSelfUpdate bool
	Status       statusData
	Overview     store.Overview
	Silent       []store.Node
	Now          time.Time
	// Machines qui ont un signal d'intrusion critique ou haut, ouvert ou en cours : plus
	// urgent qu'une faille, dit en tête de page.
	Intrusions []intrusionAlert
	// Mine, Muted : les lignes de la page Failles (vues « Me concernent » et « Bruit »), pour
	// que les chiffres de l'Aperçu soient ceux qu'on trouve en cliquant.
	Mine, Muted int
	// Signals : leurs signaux ouverts, toutes machines.
	Signals int
	// IntrusionSum : les mêmes en une ligne quand plusieurs machines en ont (overview_alerts.go).
	IntrusionSum intrusionSum
	// Breach : le signal d'intrusion critique ou haut encore ouvert le plus grave. Il prend le
	// titre de la page ; les failles passent en dessous.
	Breach *breach
	// Onboarding : l'étape de la première installation à proposer (nil : rien).
	Onboarding *onboardStep
	// Clear : la page arrive en clair depuis Internet et personne n'a accepté ce risque
	// (clearhttp.go) ; dit en tête, comme une machine muette.
	Clear bool

	Plan  store.ActionPlan
	Ready []store.Action // PR prêtes à fusionner (ouvertes, CI vert, sans conflit) : un clic, avant le reste
	// ReadyRows : les mêmes, en tête du tableau « À traiter ».
	ReadyRows []actionRow
	Now1      []actionRow // à faire maintenant (urgents), trois lignes au plus
	Map       string      // scène des metasquares (JSON)

	Patches []store.PatchEvent // correctifs devenus disponibles ces 7 derniers jours

	// Les dessins d'Atlas (static/atlas.js), chacun doublé d'un texte dans la page.
	Next      []actionRow // les gestes suivants, en bref (le plan complet est sur /correctifs)
	NextKinds []kindGroup // la suite, une ligne par genre, en lien vers son genre
	LaterN    int         // gestes de « Ensuite », lignes et genres compris
	// Upkeep : l'entretien (voir upkeep), une ligne par geste ; au-delà, UpkeepKinds, une ligne
	// par genre. UpkeepN : ses gestes, ceux que l'en-tête dit « d'entretien ».
	Upkeep      []actionRow
	UpkeepKinds []kindGroup
	UpkeepN     int
	Useful      int  // gestes à faire hors entretien : ceux que l'en-tête dit « à faire »
	NowMore     bool // des gestes urgents ne sont pas montrés ici
	Line        string
	LineReady   bool // au moins deux soirs connus : sinon une phrase plutôt qu'une courbe vide
	History     store.HistoryStats
}

// urgentCount : le nombre de gestes urgents.
func urgentCount(as []store.Action) int {
	n := 0
	for _, a := range as {
		if a.Urgent {
			n++
		}
	}
	return n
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
		key += "|" + volatileKey(d.Status, d.Update, d.Silent) + fmt.Sprintf("|p%d|i%v|o%v|c%v", len(d.Patches), d.Intrusions, d.Onboarding, d.Clear)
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
	facets, err := s.facetsOf(ctx, "", time.Now())
	if err != nil {
		s.fail(w, err)
		return
	}
	d.Mine, d.Muted = facets.counts[presetMine], facets.counts[presetNoise]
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
	d := overviewData{scope: scopeOf(r), Tab: "overview", Version: s.Version, NoSelfUpdate: s.NoSelfUpdate, Now: time.Now()}
	if sessionFolder(ctx) != "" {
		// Accès limité à un dossier : ni l'état des analyses ni les invites de l'administrateur
		// (mise à jour, première installation, adresse en clair). Machines, intrusions et
		// journal des correctifs ne lui sont de toute façon pas lus (store.Scope).
		return d, nil
	}
	var err error
	if d.Status, err = s.statusData(r); err != nil {
		return d, err
	}
	nodes, err := s.Store.Nodes(ctx, store.ScopeOf(ctx))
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
	if d.Intrusions, d.Breach, err = s.intrusionAlerts(ctx); err != nil {
		return d, err
	}
	d.IntrusionSum = sumIntrusions(d.Intrusions)
	for _, a := range d.Intrusions {
		d.Signals += a.Active
	}
	if d.Onboarding, err = s.onboarding(r); err != nil {
		return d, err
	}
	if d.Clear, err = s.clearWarning(r); err != nil {
		return d, err
	}
	d.Patches, err = s.Store.PatchLog(ctx, store.ScopeOf(ctx), d.Now.Add(-store.PatchKeep))
	return d, err
}

// intrusionAlert : une machine dont un signal d'intrusion grave attend qu'on le regarde.
type intrusionAlert struct {
	Node          string
	Active, Grave int // signaux ouverts ou en cours ; dont critiques ou hauts
}

// intrusionAlerts liste, par machine, les signaux d'intrusion actifs dès que l'un d'eux est
// critique ou haut, et le plus grave de ceux encore ouverts (personne ne s'en occupe).
func (s *Server) intrusionAlerts(ctx context.Context) ([]intrusionAlert, *breach, error) {
	sigs, err := s.Store.IntrusionSignals(ctx, store.ScopeOf(ctx), "", false)
	if err != nil {
		return nil, nil, err
	}
	var out []intrusionAlert
	idx := map[string]int{}
	for _, g := range sigs {
		if !g.Active() {
			continue
		}
		i, ok := idx[g.Node]
		if !ok {
			i = len(out)
			idx[g.Node] = i
			out = append(out, intrusionAlert{Node: g.Node})
		}
		out[i].Active++
		if grave(g.Severity) {
			out[i].Grave++
		}
	}
	top := topBreach(sigs)
	grave := out[:0]
	for _, a := range out {
		if a.Grave > 0 {
			grave = append(grave, a)
		}
	}
	return grave, top, nil
}

// sortActions range le plan comme À faire, en plus court : prêtes à fusionner, urgentes (trois
// lignes au plus), l'entretien, puis les suivantes ; au-delà, une ligne par genre renvoie à la
// page de ce genre. Les nombres des lignes et des genres font ceux de l'en-tête.
func (d *overviewData) sortActions() {
	var p actionParts
	d.Ready, p = overviewRows(d.Plan.Actions)
	d.Now1 = p.now[:min(len(p.now), 3)]
	d.NowMore = len(p.now) > len(d.Now1)
	d.Upkeep, d.UpkeepN = p.upkeep, gestes(p.upkeep)
	d.Useful = d.Plan.Todo() - d.UpkeepN
	if len(d.Upkeep) > upkeepShown {
		d.Upkeep, d.UpkeepKinds = foldKinds(d.Upkeep, 0)
		linkKinds(d.UpkeepKinds)
	}
	d.LaterN = gestes(p.later)
	d.Next, d.NextKinds = foldKinds(p.later, overviewNext)
	linkKinds(d.NextKinds)
	lazyRows(d.Now1, url.Values{paramPage: {pageApercu}, paramPart: {partNow}})
	lazyRows(d.Upkeep, url.Values{paramPage: {pageApercu}, paramPart: {partUpkeep}})
	lazyRows(d.Next, url.Values{paramPage: {pageApercu}, paramPart: {partLater}})
	d.ReadyRows = actionRows(d.Ready)
	setPart(partLabelReady, d.ReadyRows, nil)
	setPart(partLabelUrgent, d.Now1, nil)
	setPart(partLabelLater, d.Next, d.NextKinds)
	setPart(partLabelUpkeep, d.Upkeep, d.UpkeepKinds)
}

// overviewRows range le plan de l'aperçu : prêtes à fusionner, urgentes, entretien, les autres.
// Le détail d'un geste chargé à son dépliage repasse par ici, pour retrouver la même ligne.
func overviewRows(actions []store.Action) (ready []store.Action, p actionParts) {
	var u, m, o []store.Action
	for _, a := range actions {
		switch {
		case a.Decided(): // à part, sur À faire ; ni compté ni montré ici
		case a.ReadyToMerge():
			ready = append(ready, a) // déjà trié par priorité de ce qu'elles corrigent
		case a.Urgent:
			u = append(u, a)
		case upkeep(&a):
			m = append(m, a)
		default:
			o = append(o, a)
		}
	}
	return ready, actionParts{now: actionRows(u), upkeep: upkeepRows(m), later: actionRows(o)}
}

// overviewScenes prépare les deux dessins de la vue d'ensemble : la carte des cibles et la
// courbe des failles à traiter.
func (s *Server) overviewScenes(r *http.Request, d *overviewData) error {
	d.Map = mapScene(store.MergeReplicas(d.Overview.Targets), d.Plan.Actions) // une case par charge de travail
	var err error
	if d.History, err = s.Store.HistoryStats(r.Context(), store.ScopeOf(r.Context()), historyDays, time.Local); err != nil {
		return err
	}
	d.Line = lineScene(d.History.Days)
	known := 0
	for _, day := range d.History.Days {
		if day.Open >= 0 {
			known++
		}
	}
	d.LineReady = known >= 2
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
	for _, src := range st.Sources {
		fmt.Fprintf(&b, "|%s", src.Line())
	}
	fmt.Fprintf(&b, "|%+v", upd)
	for _, n := range silent {
		fmt.Fprintf(&b, "|%s%s", n.Name, n.LastSeen)
	}
	return b.String()
}

type projetsData struct {
	scope

	Tab      string
	Version  string
	Overview store.Overview
	Groups   []projectGroup
	Folders  []folderGroup // les groupes par dossier, s'il y a des dossiers (sinon nil)
	Names    []string      // dossiers connus, proposés à la saisie
	Needy    int           // groupes où il y a un geste à faire
	Urgent   int           // dont avec un geste urgent
	Nodes    int           // machines
	Targets  int           // cibles affichées (les réplicas d'une charge de travail comptent pour une)
	Now      time.Time
	// Machines : la vue de flotte, une ligne par machine, la plus pressante d'abord (à partir
	// de deux machines ; nil sinon). Asking : celles qui demandent quelque chose, sur Fleet.
	// Au-delà de fleetShown, les moins pressantes se replient dans MoreMachines (MoreAsking
	// d'entre elles demandent quelque chose).
	Machines     []store.Machine
	MoreMachines []store.Machine
	Fleet        int
	Asking       int
	MoreAsking   int
	// Uncovered : les clusters dont des nœuds n'ont pas d'Argonis (une ligne par machine en plus),
	// avec la commande d'ajout d'un secondaire (JoinHint, jeton à créer dans Réglages, Machines).
	Uncovered []store.UncoveredCluster
	JoinHint  string
	// Suggested : rangements proposés, à accepter d'un clic (hors d'un dossier).
	Suggested []store.RuleSuggestion
	// Flat : toutes les cibles en tableau (Rows) au lieu des groupes, avec sa barre (List) ;
	// TableHref et GroupsHref basculent de l'un à l'autre.
	Flat                  bool
	TableHref, GroupsHref string
	// Total : les cibles retenues ; Rows n'en est qu'une tranche, More mène à la suivante.
	Total int
	More  string
	Rows  []*targetRow
	List  gridView
}

// projectGroup : un groupe de la page Projets, avec ce qu'il y a à y faire.
type projectGroup struct {
	targetGroup

	Gestes int            // gestes utiles qui touchent au moins une cible du groupe
	Urgent int            // dont urgents
	ByID   map[string]int // gestes utiles par cible
	Place  placement      // dossier et étiquettes choisis à la main (formulaire)
	Lazy   string         // adresse de ses cibles, chargées à l'ouverture (voir foldAt) ; "" : rendues
}

func (s *Server) projets(w http.ResponseWriter, r *http.Request) {
	canonicalURL(w, r, append(slices.Clone(targetParams), paramOffset), targetSchema(nil).Parse, projectLegacy)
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
	// Les réplicas d'une charge de travail lus sur plusieurs nœuds forment une seule ligne.
	rows := store.MergeReplicas(ov.Targets)
	d := projetsData{scope: scopeOf(r), Tab: pageProjets, Version: s.Version, Overview: ov, Groups: projectGroups(groupTargets(rows), plan.Actions), Targets: len(rows), Now: time.Now()}
	if d.Folder == "" && d.Label == "" {
		d.Folders = folderGroups(rows, plan.Actions)
	}
	if err := s.placeNames(r.Context(), &d); err != nil {
		s.fail(w, err)
		return
	}
	d.showPlacement()
	if more, err := s.projetsDisplay(r, &d); err != nil {
		s.fail(w, err)
		return
	} else if more {
		s.render(w, pageProjets, "targetrows", d)
		return
	}
	nodes := map[string]bool{}
	for _, t := range ov.Targets {
		nodes[t.Node] = true
	}
	d.Nodes = len(nodes)
	for _, g := range d.Groups {
		if g.Gestes > 0 {
			d.Needy++
		}
		if g.Urgent > 0 {
			d.Urgent++
		}
	}
	s.renderCached(w, r, key, pageProjets, "layout", d)
}

// projetsDisplay prépare l'affichage demandé, tableau ou groupes. more : la requête ne veut
// que la tranche de lignes suivante du tableau.
func (s *Server) projetsDisplay(r *http.Request, d *projetsData) (more bool, err error) {
	q := listQuery(r.Context(), r.URL.Query(), targetParams)
	d.targetList(q)
	d.fold()
	if d.Flat {
		offset, _ := strconv.Atoi(r.URL.Query().Get(paramOffset))
		d.paginate(q, offset)
		return offset > 0 && r.Header.Get("HX-Request") != "", nil
	}
	// La flotte et les rangements ne s'affichent qu'avec les groupes.
	if err := d.fleet(r.Context(), s.Store); err != nil {
		return false, err
	}
	return false, d.suggestions(r.Context(), s.Store)
}

// fleet : la vue de flotte, dès deux machines.
func (d *projetsData) fleet(ctx context.Context, st *store.Store) error {
	ms, err := st.Machines(ctx, d.Now)
	if err != nil || len(ms) < 2 {
		return err
	}
	d.Machines, d.Fleet = ms, len(ms)
	shown := map[string]bool{}
	for i := range ms {
		if ms[i].Needs() {
			d.Asking++
		}
		if ms[i].Unwatched {
			shown[ms[i].Clusters[0]] = true
		}
	}
	if err := d.uncovered(ctx, st, shown); err != nil {
		return err
	}
	if len(ms) > fleetShown+2 { // replier une ou deux lignes ne ferait que les cacher
		d.Machines, d.MoreMachines = ms[:fleetShown], ms[fleetShown:]
		for i := range d.MoreMachines {
			if d.MoreMachines[i].Needs() {
				d.MoreAsking++
			}
		}
	}
	return nil
}

// uncovered : les clusters dont des nœuds n'ont pas d'Argonis, parmi ceux de la flotte affichée
// (shown : restreinte à un dossier, elle n'a que les clusters du dossier).
func (d *projetsData) uncovered(ctx context.Context, st *store.Store, shown map[string]bool) error {
	us, err := st.UncoveredNodes(ctx, store.ScopeOf(ctx))
	if err != nil {
		return err
	}
	for _, u := range us {
		if shown[u.Cluster] {
			d.Uncovered = append(d.Uncovered, u)
		}
	}
	if len(d.Uncovered) > 0 {
		d.JoinHint = store.JoinHint
	}
	return nil
}

// placeNames : les dossiers proposés pour ranger un groupe. Une session limitée à un dossier ne
// range rien et ne lit pas le nom des autres dossiers (souvent ceux des autres clients).
func (s *Server) placeNames(ctx context.Context, d *projetsData) error {
	if sessionFolder(ctx) != "" {
		return nil
	}
	folders, err := s.Store.Folders(ctx, store.ScopeOf(ctx))
	for _, f := range folders {
		d.Names = append(d.Names, f.Name)
	}
	return err
}

// showPlacement : dès qu'un dossier existe, chaque groupe a son pli « Ranger dans un
// dossier » ; avant, une seule entrée sous la liste (le gabarit), pour ne pas en semer un
// par groupe chez qui ne range rien.
func (d *projetsData) showPlacement() {
	if len(d.Names) == 0 {
		return
	}
	for i := range d.Groups {
		d.Groups[i].Place.Show = true
	}
	for i := range d.Folders {
		for j := range d.Folders[i].Groups {
			d.Folders[i].Groups[j].Place.Show = true
		}
	}
}

// projectGroups compte les gestes de chaque groupe et range d'abord les groupes où il y a
// quelque chose d'urgent, puis ceux où il y a quelque chose à faire ; l'ordre d'origine
// (machines, projets par nom, le reste) départage. Les gestes d'entretien ne comptent pas.
func projectGroups(gs []targetGroup, actions []store.Action) []projectGroup {
	where := map[string]int{} // cible → groupe
	out := make([]projectGroup, len(gs))
	for i, g := range gs {
		out[i] = projectGroup{targetGroup: g, ByID: map[string]int{}, Place: placementOf(g.Targets)}
		for _, t := range g.Targets {
			where[t.ID] = i
		}
	}
	for _, a := range actions {
		if a.Relevant > 0 {
			countAction(out, where, a)
		}
	}
	slices.SortStableFunc(out, func(a, b projectGroup) int { return needRank(a.Urgent, a.Gestes) - needRank(b.Urgent, b.Gestes) })
	return out
}

// needRank : 0 avec un geste urgent, 1 avec un geste à faire, 2 sinon.
func needRank(urgent, gestes int) int {
	switch {
	case urgent > 0:
		return 0
	case gestes > 0:
		return 1
	}
	return 2
}

// countAction compte un geste dans chaque cible qu'il touche, et une seule fois par groupe.
func countAction(gs []projectGroup, where map[string]int, a store.Action) {
	seen := map[int]bool{}
	for _, t := range a.Targets {
		i, ok := where[t.ID]
		if !ok {
			continue
		}
		gs[i].ByID[t.ID]++
		if seen[i] {
			continue
		}
		seen[i] = true
		gs[i].Gestes++
		if a.Urgent {
			gs[i].Urgent++
		}
	}
}

type faillesData struct {
	scope

	Tab      string
	Version  string
	Overview store.Overview
	Resolved []store.Resolved
	Filter   store.FindingFilter
	Filtered bool // un filtre réduit la liste : le titre dit « correspondent »
	Rows     rowPage
	List     gridView
	Rules    []string // les règles « + Filtre » en place, reprises par les exports
	// Everything : relevance=all, aucune restriction implicite de pertinence.
	Everything bool
	// Noise, Dismissed : les failles des onglets « Bruit » et « Écartées », dites au pied de la
	// liste avec les mêmes nombres.
	Noise, Dismissed int
	Now              time.Time
}

// legacy : les anciens paramètres d'une liste et les règles qu'ils disent.
type legacy map[string]func(value string) []grid.Rule

// flagRule : un ancien drapeau « =1 ».
func flagRule(field, value string) func(string) []grid.Rule {
	return func(v string) []grid.Rule {
		if v != "1" {
			return nil
		}
		return []grid.Rule{{Field: field, Op: grid.Is, Value: value}}
	}
}

// translate remplace dans q les anciens paramètres par leurs règles, et dit s'il y en avait.
func translate(q url.Values, old legacy) bool {
	found := false
	for _, name := range slices.Sorted(maps.Keys(old)) {
		if !q.Has(name) {
			continue
		}
		rules := old[name](q.Get(name))
		if len(rules) == 0 {
			continue // « vue=groupes », « relevance=all » : des paramètres qui le restent
		}
		for _, rule := range rules {
			q.Add(grid.ParamFilter, rule.Param())
		}
		q.Del(name)
		found = true
	}
	return found
}

// canonicalURL : avant tout rendu, le formulaire « + Filtre » (ajout, op, v) et les anciens
// paramètres deviennent des règles f dans la requête, pour que la barre les montre et les
// retire. Après le formulaire, htmx pose cette adresse-là.
func canonicalURL(w http.ResponseWriter, r *http.Request, params []string, parse func(url.Values) []grid.Rule, old legacy) {
	q := r.URL.Query()
	translated, added := translate(q, old), q.Has("ajout")
	if !translated && !added {
		return
	}
	st := grid.State{Path: r.URL.EscapedPath(), Query: listQuery(r.Context(), q, params)}
	canonical := st.Canonical(parse(q))
	if added && r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Push-Url", canonical)
	}
	_, r.URL.RawQuery, _ = strings.Cut(canonical, "?")
}

func (s *Server) failles(w http.ResponseWriter, r *http.Request) {
	canonicalURL(w, r, failleParams, findingSchema(nil, time.Now()).Parse, findingLegacy)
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
	rows, err := s.findingRows(r, f, q)
	if err != nil {
		s.fail(w, err)
		return
	}
	resolved, err := s.Store.ResolvedTriage(ctx, store.ScopeOf(ctx))
	if err != nil {
		s.fail(w, err)
		return
	}
	now := time.Now()
	facets, err := s.facetsOf(ctx, f.TargetID, now)
	if err != nil {
		s.fail(w, err)
		return
	}
	d := faillesData{scope: scopeOf(r), Tab: pageFailles, Version: s.Version, Overview: ov, Resolved: resolved, Filter: f, Rows: rows, Now: now}
	d.List = findingView(pathFailles, listQuery(ctx, q, failleParams), f, facets, rows.Sev, now)
	for _, rule := range findingSchema(nil, d.Now).Parse(q) {
		d.Rules = append(d.Rules, rule.Param())
	}
	d.Everything = q.Get(paramRelevance) == periodAll
	d.Noise, d.Dismissed = facets.counts[presetNoise], facets.counts[presetDismissed]
	d.Filtered = d.List.Bar.Clear != ""
	s.renderCached(w, r, key, pageFailles, "layout", d)
}

// settingsPanelGet rafraîchit un panneau (suivi d'un message d'essai en attente).
func (s *Server) settingsPanelGet(w http.ResponseWriter, r *http.Request) {
	s.settingsPanel(w, r, r.URL.Query().Get("tab"), "", nil)
}

type veilleData struct {
	Tab, Version string
	Feeds        map[string]store.Feed
	Matched      int // annonces des flux qui citent l'inventaire
	Total        int // lignes sans aucun filtre
	Rows         []*veilleRow
	List         gridView
}

// Bornes de la page Veille : les plus récentes d'abord.
const (
	veilleMatched = 50
	veilleLatest  = 200
	veilleAdvice  = 200
)

// veille montre ce qui est annoncé avant d'être une faille complète : pré-annonces des
// flux RSS / Atom et avis sans numéro CVE.
func (s *Server) veille(w http.ResponseWriter, r *http.Request) {
	canonicalURL(w, r, veilleParams, veilleSchema(nil).Parse, nil)
	key := s.pageKey(r)
	if s.serveCached(w, r, key) {
		return
	}
	ctx := r.Context()
	d := veilleData{Tab: pageVeille, Version: s.Version}
	var err error
	if d.Feeds, err = s.Store.Feeds(ctx); err != nil {
		s.fail(w, err)
		return
	}
	matched, err := s.Store.Announcements(ctx, true, veilleMatched)
	if err != nil {
		s.fail(w, err)
		return
	}
	latest, err := s.Store.Announcements(ctx, false, veilleLatest)
	if err != nil {
		s.fail(w, err)
		return
	}
	fs, err := s.Store.FindingRefs(ctx, store.FindingFilter{Relevance: relevance.Relevant, Limit: 5000})
	if err != nil {
		s.fail(w, err)
		return
	}
	var advice []*store.Finding
	for _, f := range fs {
		if len(f.CVEs) == 0 && len(advice) < veilleAdvice {
			advice = append(advice, f)
		}
	}
	rows := veilleRows(matched, latest, advice)
	d.Matched, d.Total = len(matched), len(rows)
	d.List, d.Rows = veilleList(listQuery(ctx, r.URL.Query(), veilleParams), rows)
	s.renderCached(w, r, key, pageVeille, "layout", d)
}

// ---- Introuvable : une page, avec le dock et un chemin de retour.

const pageMissing = "introuvable"

// Ce qui manque, pour la phrase de la page.
const (
	missingPage   = ""
	missingTarget = "target"
	missingVuln   = "vuln"
)

type missingData struct {
	Tab, Version string
	What         string
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) { s.missing(w, r, missingPage) }

// missing répond 404 : une page au navigateur, un texte court aux fragments et aux scripts.
func (s *Server) missing(w http.ResponseWriter, r *http.Request, what string) {
	if r.Header.Get("HX-Request") == "true" || !strings.Contains(r.Header.Get("Accept"), "text/html") {
		http.Error(w, "introuvable", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	if err := s.pages[pageMissing].ExecuteTemplate(w, "layout", missingData{Tab: pageMissing, Version: s.Version, What: what}); err != nil {
		slog.Error("rendu", "page", pageMissing, "erreur", err)
	}
}
