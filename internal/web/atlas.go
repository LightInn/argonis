package web

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/web/grid"
)

// Données des dessins d'Atlas (static/atlas.js) et des écrans qu'ajoute la bible de design :
// le pré (ce que dit le paysage), la palette ⌘K, le tiroir des alertes, le plan d'action
// complet et le pré en plein écran. Chaque dessin a son équivalent en texte dans la page.

// js sérialise les données d'un dessin ; une donnée non sérialisable (une erreur de
// programmation) donne un dessin vide plutôt qu'une page en erreur.
func js(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		slog.Error("dessin non sérialisable", "erreur", err)
		return "null"
	}
	return string(b)
}

// writeJSON envoie une réponse JSON ; un client parti entre-temps n'a plus rien à recevoir.
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Debug("réponse non envoyée", "erreur", err)
	}
}

func frNum(f float64, dec int) string {
	return strings.Replace(fmt.Sprintf("%.*f", dec, f), ".", ",", 1)
}

// lineScene : les failles ouvertes en fin de journée, jour après jour (-1 : inconnu).
func lineScene(days []store.HistoryDay) string {
	vals := make([]int, len(days))
	for i, d := range days {
		vals[i] = d.Open
	}
	if len(days) == 0 {
		return lineOf(vals, time.Time{}, time.Time{}, nil)
	}
	return lineOf(vals, days[0].Day, days[len(days)-1].Day, nil)
}

// lineOf : une courbe, un point par jour ; more : ses autres réglages (hauteur, couleur).
func lineOf(vals []int, first, last time.Time, more map[string]any) string {
	m := map[string]any{"kind": "line", "values": vals, "first": "", "last": ""}
	if !first.IsZero() {
		m["first"], m["last"] = shortDay(first), shortDay(last)
	}
	maps.Copy(m, more)
	return js(m)
}

// ---- /scene : ce que dit le pré

// sceneSilent : une machine muette. Days fait monter la brume (un jour au moins) ; For dit
// la durée réelle (« 15 min », « 3 j »), vide si la machine n'a encore rien envoyé.
type sceneSilent struct {
	Name string `json:"name"`
	Days int    `json:"days"`
	For  string `json:"for"`
}

type sceneJSON struct {
	Critical int           `json:"critical"` // failles critiques pertinentes ouvertes (écrit, pas dessiné)
	Urgent   int           `json:"urgent"`   // lanternes : une par geste urgent du plan d'action
	Running  bool          `json:"running"`  // lucioles : une collecte est en cours
	Fog      int           `json:"fog"`      // brume : jours de silence du serveur le plus muet
	Silent   []sceneSilent `json:"silent"`
	LastFix  string        `json:"last_fix"` // étoile filante : la dernière faille éteinte
	Alerts   int           `json:"alerts"`
	// Intrusions : signaux d'intrusion ouverts ; le dock d'ordinateur montre alors l'entrée
	// Intrusions, qu'il garde sinon pour la page elle-même.
	Intrusions int `json:"intrusions"`
	// Breach : signaux d'intrusion critiques ou hauts encore ouverts. Le paysage est en alerte :
	// une lanterne chacun, comme un geste urgent, et sa phrase les dit d'abord.
	Breach int `json:"breach"`
}

func (s *Server) sceneData(r *http.Request) (sceneJSON, error) {
	ctx := r.Context()
	var d sceneJSON
	ov, err := s.Store.Overview(ctx)
	if err != nil {
		return d, err
	}
	d.Critical = ov.Relevant.Critical
	// Une lanterne par critique restait toujours allumée : un serveur ordinaire en compte des
	// dizaines, un cluster des milliers. Elle dit plutôt ce qu'on peut faire tout de suite :
	// un geste urgent (corrigeable, priorité ≥ 70), et s'éteint quand il est fait.
	plan, err := s.Store.Actions(ctx, "", "")
	if err != nil {
		return d, err
	}
	d.Urgent = plan.Urgent
	st, err := s.statusData(r)
	if err != nil {
		return d, err
	}
	d.Running = st.Running
	nodes, err := s.Store.Nodes(ctx, store.ScopeOf(ctx))
	if err != nil {
		return d, err
	}
	now := time.Now()
	for _, n := range nodes {
		if n.Silent(now) {
			days, since := max(1, int(now.Sub(n.LastSeen).Hours()/24)), ""
			if n.LastSeen.IsZero() {
				days = 1
			} else {
				since = elapsed(n.LastSeen)
			}
			d.Silent = append(d.Silent, sceneSilent{n.Name, days, since})
			d.Fog = max(d.Fog, days)
		}
	}
	evs, _, err := s.Store.History(ctx, store.ScopeOf(ctx), store.HistoryFilter{Kind: "resolved", Limit: 1})
	if err != nil {
		return d, err
	}
	if len(evs) > 0 {
		d.LastFix = evs[0].At.UTC().Format(time.RFC3339Nano)
	}
	as, err := s.alertItems(r)
	if err != nil {
		return d, err
	}
	d.Alerts = len(as)
	sigs, err := s.Store.IntrusionSignals(ctx, store.ScopeOf(ctx), "", false)
	if err != nil {
		return d, err
	}
	// Le badge ne compte que ce qui attend quelqu'un, comme la page : ni acceptés ni faux positifs.
	d.Intrusions, d.Breach = len(activeSignals(sigs)), len(breaches(sigs))
	return d, nil
}

func (s *Server) scene(w http.ResponseWriter, r *http.Request) {
	d, err := s.sceneData(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, d)
}

// ---- /palette : l'index de la palette ⌘K (les cibles)

type paletteTarget struct {
	Name    string `json:"name"`
	Project string `json:"project,omitempty"`
	Node    string `json:"node"`
	Image   string `json:"image,omitempty"`
	Href    string `json:"href"`
	Crit    int    `json:"crit,omitempty"`
}

func (s *Server) palette(w http.ResponseWriter, r *http.Request) {
	ov, err := s.Store.Overview(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	out := struct {
		Targets []paletteTarget `json:"targets"`
	}{Targets: []paletteTarget{}}
	for _, t := range ov.Targets {
		if !t.Present {
			continue
		}
		name := t.Name
		if t.CoolifyName != "" {
			name = t.CoolifyName
		}
		project := t.Project
		if project == "" {
			project = t.CoolifyProject
		}
		out.Targets = append(out.Targets, paletteTarget{
			Name: name, Project: project, Node: t.Node, Image: t.Image,
			Href: "/targets/" + url.PathEscape(t.ID), Crit: t.Relevant.Critical,
		})
	}
	writeJSON(w, out)
}

// ---- /alertes : le tiroir

type alertItem struct {
	Level string // alertCrit, alertHigh, alertMedium, alertInfo (classes CSS du tiroir)
	Title string
	Text  string
	Href  string
	Link  string
}

// Niveaux d'une alerte du tiroir, repris tels quels par la feuille de style.
const (
	alertCrit   = "crit"
	alertHigh   = "haute"
	alertMedium = "moy"
	alertInfo   = "info"
)

func (s *Server) alertItems(r *http.Request) ([]alertItem, error) {
	ctx := r.Context()
	now := time.Now()
	st, err := s.statusData(r)
	if err != nil {
		return nil, err
	}
	out := scanAlerts(st)
	nodes, err := s.Store.Nodes(ctx, store.ScopeOf(ctx))
	if err != nil {
		return nil, err
	}
	out = append(out, nodeAlerts(nodes, now)...)
	sigs, err := s.Store.IntrusionSignals(ctx, store.ScopeOf(ctx), "", false)
	if err != nil {
		return nil, err
	}
	out = append(out, intrusionAlerts(sigs)...)
	evs, _, err := s.Store.History(ctx, store.ScopeOf(ctx), store.HistoryFilter{Since: now.Add(-24 * time.Hour), Kind: store.EventNew, Limit: 500})
	if err != nil {
		return nil, err
	}
	out = append(out, newVulnAlerts(evs)...)
	ann, err := s.Store.Announcements(ctx, true, 20)
	if err != nil {
		return nil, err
	}
	out = append(out, announceAlerts(ann, now)...)
	upd, err := s.updateAlerts(r)
	return append(out, upd...), err
}

// seeStatus : le lien d'une alerte d'analyse, vers l'état sur l'aperçu.
const seeStatus = "Voir l'état"

// scanAlerts : la dernière analyse a échoué, ou celle en cours est bloquée.
func scanAlerts(st statusData) []alertItem {
	var out []alertItem
	switch {
	case st.Last == nil || st.Last.Status == "ok" || st.Last.Status == store.ScanInterrupted:
		// Une analyse interrompue par un arrêt demandé n'a pas échoué.
	case store.IsKilledScan(st.Last.Message):
		// Coupée net (arrêt brutal, mémoire épuisée) : relancée aussitôt au redémarrage, elle
		// est dite même pendant sa relance, sans quoi une analyse tuée à chaque fois resterait
		// « en cours » pour toujours, sans alerte.
		out = append(out, alertItem{alertCrit, "La dernière analyse a été coupée net", "Le collecteur s'est arrêté pendant l'analyse " + ago(st.Last.FinishedAt) + " (arrêt brutal, mémoire épuisée ou plantage) : journalctl -u argonis-collector.", "/", seeStatus})
	case !st.Running:
		out = append(out, alertItem{alertCrit, "La dernière analyse a échoué", "Terminée " + ago(st.Last.FinishedAt) + " : les résultats ne sont plus à jour.", "/", seeStatus})
	}
	if st.Run != nil && st.Run.Stalled {
		out = append(out, alertItem{alertHigh, "L'analyse en cours ne donne plus signe de vie", "Le collecteur semble bloqué : journalctl -u argonis-collector.", "/", seeStatus})
	}
	return out
}

// elapsed : le temps écoulé, à mettre après « depuis » (« depuis 3 h », pas « depuis il y a 3 h »).
func elapsed(t time.Time) string { return strings.TrimPrefix(ago(t), "il y a ") }

// nodeAlerts : une alerte par machine muette.
func nodeAlerts(nodes []store.Node, now time.Time) []alertItem {
	var out []alertItem
	for _, n := range nodes {
		if n.Silent(now) {
			out = append(out, alertItem{alertHigh, n.Name + " est muette", "Rien reçu depuis " + elapsed(n.LastSeen) + " : son inventaire n'est plus à jour.", "/parametres?tab=cluster", labelMachines})
		}
	}
	return out
}

// activeSignals : les signaux ouverts ou en cours.
func activeSignals(sigs []store.IntrusionSignal) []store.IntrusionSignal {
	var out []store.IntrusionSignal
	for _, g := range sigs {
		if g.Active() {
			out = append(out, g)
		}
	}
	return out
}

// intrusionAlerts : les signaux d'intrusion ouverts, en une alerte, critique si l'un l'est.
func intrusionAlerts(all []store.IntrusionSignal) []alertItem {
	sigs := activeSignals(all)
	if len(sigs) == 0 {
		return nil
	}
	lvl := alertHigh
	for _, g := range sigs {
		if g.Severity == "critique" {
			lvl = alertCrit
		}
	}
	return []alertItem{{lvl, count(len(sigs), "signal d'intrusion ouvert", "signaux d'intrusion ouverts"), sigs[0].Node + " : " + sigs[0].Title, "/intrusions", "Intrusions"}}
}

// newVulnAlerts : les failles critiques et les failles exploitées apparues (24 h).
func newVulnAlerts(evs []store.HistoryEvent) []alertItem {
	evs = slices.DeleteFunc(evs, func(e store.HistoryEvent) bool { return e.Kind != store.EventNew })
	crit, kev := 0, 0
	for _, e := range evs {
		if e.Severity == osv.Critical {
			crit++
		}
		if e.KEV {
			kev++
		}
	}
	var out []alertItem
	if crit > 0 {
		out = append(out, alertItem{alertCrit, count(crit, "faille critique apparue", "failles critiques apparues") + " en 24 h", "Une lanterne de plus dans le pré pour chacune.", "/failles?severity=CRITICAL&since=1#findings", "Les voir"})
	}
	if kev > 0 {
		out = append(out, alertItem{alertCrit, count(kev, "faille exploitée apparue", "failles exploitées apparues") + " en 24 h", "Catalogue KEV de la CISA : exploitée en conditions réelles.", "/failles?kev=1&since=1#findings", "Les voir"})
	}
	return out
}

// announceAlerts : les pré-annonces qui concernent l'inventaire, des 7 derniers jours.
func announceAlerts(ann []store.Announcement, now time.Time) []alertItem {
	recent := 0
	for _, a := range ann {
		if now.Sub(a.When()) < 7*24*time.Hour {
			recent++
		}
	}
	if recent == 0 {
		return nil
	}
	return []alertItem{{alertMedium, count(recent, "pré-annonce vous concerne", "pré-annonces vous concernent"), "Annoncées ces 7 derniers jours, avant les versions touchées.", "/veille", "Veille"}}
}

// updateAlerts : une version d'Argonis plus récente, quand la mise à jour passe par ici.
func (s *Server) updateAlerts(r *http.Request) ([]alertItem, error) {
	if s.NoSelfUpdate {
		return nil, nil
	}
	upd, err := s.updateData(r)
	if err != nil || !upd.Available {
		return nil, err
	}
	return []alertItem{{alertInfo, "Argonis " + upd.Latest + " est disponible", "Installée : " + upd.Version + ".", "/parametres?tab=updates", "Mettre à jour"}}, nil
}

func (s *Server) alertes(w http.ResponseWriter, r *http.Request) {
	as, err := s.alertItems(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, "partials", "alerts-list", as)
}

// ---- /correctifs : le plan d'action complet

type correctifsData struct {
	scope

	Tab, Version string
	Plan         store.ActionPlan
	Ready        []store.Action
	ReadyRows    []actionRow // les mêmes, en lignes du tableau
	Now          []actionRow // urgents ; toutes les lignes quand le tableau est trié
	// Upkeep : l'entretien (voir upkeep), une ligne par geste ; au-delà de upkeepShown lignes,
	// UpkeepKinds, une par genre. UpkeepN : ses gestes.
	Upkeep      []actionRow
	UpkeepKinds []kindGroup
	UpkeepN     int
	// Later : les premières lignes de « Ensuite », LaterKinds la suite repliée par genre ;
	// LaterN : ses gestes, plis compris. Filtré sur un genre (?kind=), tout est en lignes.
	Later      []actionRow
	LaterKinds []kindGroup
	LaterN     int
	// Prepare : les montées majeures et les changements de série sans urgence, à part. PrepareN : ses gestes.
	Prepare      []actionRow
	PrepareKinds []kindGroup
	PrepareN     int
	Decided      []actionRow // décidés (en cours, reportés, risque accepté) : repliés, à part
	DecidedN     int         // gestes décidés (une ligne peut en réunir plusieurs)
	Common       []string    // étapes répétées dans plusieurs gestes : dites une fois
	Kinds        []kindCount
	List         gridView
	Filtered     bool
	sorted       bool
	filter       actionFilter
	views        map[string]int // gestes par partie, avant tout filtre
	total        int
	Before       int // failles distinctes sur les cibles touchées
	After        int
	Overview     store.Overview
}

type kindCount struct {
	Kind, Label string
	N           int
}

// actionKindLabels : le nom de chaque genre de gestes dans le filtre (ActExpose : store.ExposeNouns,
// selon qu'ils ferment ou vérifient).
var actionKindLabels = map[string]string{
	store.ActHost: "paquets de l'hôte", store.ActImage: "image plus récente", store.ActRebuild: "reconstruire",
	store.ActDep: "dépendance directe", store.ActDeps: "dépendances indirectes", store.ActMitigate: "réduire l'exposition",
	store.ActService: "services de l'hôte", store.ActKernel: "noyau", store.ActRestart: "redémarrages", store.ActHarden: "bases mal réglées",
	store.ActArgonis: "version d'Argonis",
	store.ActBackup:  "bases sans sauvegarde trouvée", store.ActCoverage: "nœuds sans Argonis",
	store.ActUnread: "cibles non lues", store.ActOSEnd: "systèmes en fin de support", store.ActVersion: "versions non déterminées",
}

func (s *Server) correctifs(w http.ResponseWriter, r *http.Request) {
	canonicalURL(w, r, actionParams, actionSchema(nil).Parse, actionLegacy)
	key := s.pageKey(r)
	if s.serveCached(w, r, key) {
		return
	}
	ctx := r.Context()
	plan, err := s.Store.Actions(ctx, "", "")
	if err != nil {
		s.fail(w, err)
		return
	}
	ov, err := s.Store.Overview(ctx)
	if err != nil {
		s.fail(w, err)
		return
	}
	q := r.URL.Query()
	d := newCorrectifs(plan, q)
	d.scope, d.Tab, d.Version, d.Overview = scopeOf(r), "correctifs", s.Version, ov
	d.arrange()
	d.sort(actionSortSchema.ParseSort(q))
	d.List = actionBar(listQuery(ctx, q, actionParams), d.filter, d.views, d.total, d.Kinds)
	s.renderCached(w, r, key, "correctifs", "layout", d)
}

// newCorrectifs : la page sur un plan, avec ce que l'adresse demande d'en montrer. Les détails
// chargés à la demande repassent par ici, pour retrouver les mêmes lignes.
func newCorrectifs(plan store.ActionPlan, q url.Values) correctifsData {
	f := parseActionFilter(q)
	return correctifsData{Plan: plan, Filtered: f.active(), filter: f, sorted: q.Get(grid.ParamSort) != ""}
}

// arrange range la page : les parts, l'adresse du détail de chaque ligne, puis les plis par
// genre de l'entretien et de la traîne de « Ensuite » (aucun pli quand la page est filtrée
// sur un genre : elle le montre en entier).
func (d *correctifsData) arrange() {
	p := d.rows(nil)
	d.Now, d.Upkeep, d.Later, d.Prepare, d.Decided = p.now, p.upkeep, p.later, p.prepare, p.decided
	base := func(part string) url.Values {
		v := url.Values{paramPage: {pageCorrectifs}, paramPart: {part}, "q": {d.filter.Query}}
		for _, r := range d.filter.rules {
			v.Add(grid.ParamFilter, r.Param())
		}
		return v
	}
	lazyRows(d.Now, base(partNow))
	lazyRows(d.Upkeep, base(partUpkeep))
	lazyRows(d.Later, base(partLater))
	lazyRows(d.Prepare, base(partPrepare))
	lazyRows(d.Decided, base(partDecided))
	defer d.label() // après les plis, qui prennent eux aussi le nom de leur partie
	d.UpkeepN, d.LaterN, d.PrepareN = gestes(d.Upkeep), gestes(d.Later), gestes(d.Prepare)
	if d.Filtered || d.sorted {
		return
	}
	if len(d.Upkeep) > upkeepShown {
		d.Upkeep, d.UpkeepKinds = foldKinds(d.Upkeep, 0)
		lazyKinds(d.UpkeepKinds, base(partUpkeep))
	}
	d.Prepare, d.PrepareKinds = foldKinds(d.Prepare, upkeepShown)
	lazyKinds(d.PrepareKinds, base(partPrepare))
	d.Later, d.LaterKinds = foldKinds(d.Later, laterShown)
	lazyKinds(d.LaterKinds, base(partLater))
}

// label écrit sur chaque ligne du tableau la partie du plan d'où elle vient.
func (d *correctifsData) label() {
	d.ReadyRows = actionRows(d.Ready)
	setPart(partLabelReady, d.ReadyRows, nil)
	setPart(partLabelUrgent, d.Now, nil)
	setPart(partLabelLater, d.Later, d.LaterKinds)
	setPart("À préparer", d.Prepare, d.PrepareKinds)
	setPart(partLabelUpkeep, d.Upkeep, d.UpkeepKinds)
	setPart("Décidé", d.Decided, nil)
}

// Les parties d'un tableau de gestes (colonne « Partie »), sur l'Aperçu et sur À faire.
const (
	partLabelReady  = "PR prête"
	partLabelUrgent = "Urgent"
	partLabelLater  = "Ensuite"
	partLabelUpkeep = "Entretien"
)

func setPart(label string, rows []actionRow, kinds []kindGroup) {
	for i := range rows {
		rows[i].Part = label
	}
	for i := range kinds {
		kinds[i].Part = label
	}
}

// sort range toutes les lignes à faire en un seul ordre : les parties s'y mêlent, la colonne
// « Partie » les distingue. Les décidés restent à part.
func (d *correctifsData) sort(order grid.Sort) {
	if order.Key == "" {
		return
	}
	all := slices.Concat(d.ReadyRows, d.Now, d.Later, d.Prepare, d.Upkeep)
	d.ReadyRows, d.Later, d.Prepare, d.Upkeep = nil, nil, nil, nil
	d.Now = actionSortSchema.Apply(all, nil, order)
}

// gestes compte les gestes de lignes (une ligne peut en réunir plusieurs).
func gestes(rows []actionRow) int {
	n := 0
	for i := range rows {
		n += len(rows[i].Same)
	}
	return n
}

// actionParts : les parts de À faire.
type actionParts struct{ now, upkeep, later, prepare, decided []actionRow }

// part : les lignes d'une part, désignée comme dans l'adresse du détail d'une ligne.
func (p actionParts) part(name string) []actionRow {
	switch name {
	case partUpkeep:
		return p.upkeep
	case partLater:
		return p.later
	case partPrepare:
		return p.prepare
	case partDecided:
		return p.decided
	}
	return p.now
}

// rows range les gestes de À faire : maintenant, entretien, ensuite, décidés. Les remarques
// répétées sortent des gestes (d.Common). Le détail d'un geste chargé à son dépliage repasse
// par ici, pour retrouver la même ligne : keep n'y garde que les gestes de cette ligne (les
// remarques répétées se comptent toujours sur toute la page).
func (d *correctifsData) rows(keep func(*store.Action) bool) actionParts {
	rest := d.sortActions()
	d.Common = repeatedNotes(rest)
	var n, u, l, pr, dd []store.Action
	for _, a := range rest {
		if keep != nil && !keep(&a) {
			continue
		}
		a = withoutNotes(a, d.Common)
		switch {
		case a.Decided():
			dd = append(dd, a)
			d.DecidedN++
		case a.Urgent:
			n = append(n, a) // une montée majeure y reste, avec sa mention : la faille presse
		case a.ToPrepare():
			pr = append(pr, a)
		case upkeep(&a):
			u = append(u, a)
		default:
			l = append(l, a)
		}
	}
	return actionParts{now: actionRows(n), upkeep: upkeepRows(u), later: actionRows(l), prepare: actionRows(pr), decided: actionRows(dd)}
}

// kindLabel : le nom d'un genre de gestes dans le filtre ; n gestes, dont checks à vérifier.
func kindLabel(k string, n, checks int) string {
	if k == store.ActExpose {
		return store.ExposeNouns(n-checks, checks)[1]
	}
	return actionKindLabels[k]
}

// sortActions compte les actions par geste, met de côté celles prêtes à fusionner et
// renvoie les autres, filtrées selon l'adresse.
func (d *correctifsData) sortActions() []store.Action {
	counts := map[string]int{}
	d.views, d.total = map[string]int{}, 0
	checks := 0 // gestes « expose » qui ne font que vérifier (le nom du filtre le dit)
	var rest []store.Action
	for _, a := range d.Plan.Actions {
		// Un seul compte des gestes, le même que l'en-tête (Plan.Todo) : les décidés sont annoncés
		// à part.
		if !a.Decided() {
			counts[a.Kind]++
			if a.ToCheck {
				checks++
			}
		}
		view := actionView(&a)
		d.views[view]++
		d.total++
		switch {
		case !d.filter.keeps(&a):
		case a.ReadyToMerge() && !a.Decided():
			d.Ready = append(d.Ready, a)
		default:
			rest = append(rest, a)
		}
	}
	for _, k := range []string{store.ActExpose, store.ActHarden, store.ActKernel, store.ActRestart, store.ActHost, store.ActService, store.ActImage, store.ActRebuild, store.ActDep, store.ActDeps, store.ActMitigate, store.ActOSEnd, store.ActArgonis, store.ActBackup, store.ActCoverage, store.ActUnread, store.ActVersion} {
		if counts[k] > 0 {
			d.Kinds = append(d.Kinds, kindCount{k, kindLabel(k, counts[k], checks), counts[k]})
		}
	}
	return rest
}

// actionRow : une ligne de la liste des gestes, deux lignes de texte repliée (quoi ; où et
// gain), les étapes au dépliage. Les gestes de même genre et de même titre dans plusieurs
// projets (« Mettre à jour les dépendances npm de app ») n'en font qu'une.
type actionRow struct {
	Title string // « Réduire l'exposition de 6 cibles… » ; sinon le titre du geste
	// Genre : le nom du genre de geste ; Part : la partie du plan (À faire seulement).
	Genre, Part      string
	First            store.Action
	Same             []store.Action // les gestes de la ligne, dans l'ordre du plan
	Projects         []string
	Urgent           bool
	MinFix, MaxFix   int
	Exploited, Total int // failles exploitées corrigées (le plus d'un geste) ; cibles touchées
	// SameSteps : tous les gestes de la ligne ont les mêmes étapes et la même commande, dites
	// une fois au-dessus des projets.
	SameSteps bool
	// Lazy : adresse du détail de la ligne (étapes, commande, décision), chargé à son
	// dépliage ; vide, le détail est rendu avec la page.
	Lazy string
}

// Many : la ligne réunit plusieurs gestes.
func (r actionRow) Many() bool { return len(r.Same) > 1 }

// ShowProject : le projet dit quelque chose de plus que les cibles (« node1 · node1 », non).
func (r actionRow) ShowProject() bool {
	p := r.First.Project
	if p == "" {
		return false
	}
	for _, t := range r.First.Targets {
		if t.Name == p {
			return false
		}
	}
	return true
}

// addProjects : les projets du geste, ajoutés à ceux de la ligne ; un geste qui en regroupe plusieurs (même image de base)
// les nomme tous.
func addProjects(have []string, a store.Action) []string {
	projects := a.Projects
	if len(projects) == 0 && a.Project != "" {
		projects = []string{a.Project}
	}
	for _, p := range projects {
		if !slices.Contains(have, p) {
			have = append(have, p)
		}
	}
	return have
}

// rowKey : ce qui range deux gestes sur la même ligne.
type rowKey struct{ kind, title string }

func rowKeyOf(a *store.Action) rowKey {
	if a.Kind == store.ActMitigate {
		return rowKey{kind: a.Kind} // « Réduire l'exposition de X » : le même geste, cible après cible
	}
	return rowKey{a.Kind, a.Title}
}

func actionRows(as []store.Action) []actionRow {
	idx := map[rowKey]int{}
	var out []actionRow
	for _, a := range as {
		k := rowKeyOf(&a)
		i, ok := idx[k]
		if !ok {
			i = len(out)
			idx[k] = i
			checks := 0
			if a.ToCheck {
				checks = 1
			}
			out = append(out, actionRow{Title: a.Title, First: a, MinFix: a.Fixes, Genre: kindLabel(a.Kind, 1, checks)})
		}
		r := &out[i]
		r.Same = append(r.Same, a)
		r.Projects = addProjects(r.Projects, a)
		r.Urgent = r.Urgent || a.Urgent
		r.MinFix, r.MaxFix = min(r.MinFix, a.Fixes), max(r.MaxFix, a.Fixes)
		r.Exploited = max(r.Exploited, a.Exploited)
		r.Total += len(a.Targets)
		r.SameSteps = len(r.Same) == 1 || r.SameSteps && a.Command == r.First.Command && a.Verify == r.First.Verify && slices.Equal(a.Steps, r.First.Steps)
		if a.Kind == store.ActMitigate && len(r.Same) > 1 {
			r.Title = "Réduire l'exposition de " + strconv.Itoa(r.Total) + " cibles en attendant un correctif"
		}
	}
	return out
}

// commonSteps sort des gestes les remarques générales (store.Action.Notes) que deux gestes ou
// plus répètent : la page les dit une fois, en tête. Les consignes restent dans chaque geste,
// qui doit se suivre seul. Les gestes rendus sont des copies dont seule la liste d'étapes
// change : celles du plan, partagées, ne sont pas touchées.
func commonSteps(actions []store.Action) ([]string, []store.Action) {
	common := repeatedNotes(actions)
	if len(common) == 0 {
		return nil, actions
	}
	out := make([]store.Action, len(actions))
	for i, a := range actions {
		out[i] = withoutNotes(a, common)
	}
	return common, out
}

// withoutNotes : la copie du geste sans les remarques dites une fois en tête de page.
func withoutNotes(a store.Action, common []string) store.Action {
	if len(common) > 0 {
		a.Steps = slices.DeleteFunc(slices.Clone(a.Steps), func(st string) bool { return slices.Contains(common, st) })
	}
	return a
}

// repeatedNotes : les remarques générales présentes dans deux gestes ou plus, dans l'ordre où
// elles apparaissent.
func repeatedNotes(actions []store.Action) []string {
	seen := map[string]int{}
	var order []string
	for _, a := range actions {
		for _, st := range slices.Compact(slices.Sorted(slices.Values(a.Notes))) {
			if seen[st] == 0 {
				order = append(order, st)
			}
			seen[st]++
		}
	}
	return slices.DeleteFunc(order, func(st string) bool { return seen[st] < 2 })
}

// ---- /pre : le pré en plein écran, lisible de loin (écran de veille)

type preData struct {
	Tab, Version string
	Scene        sceneJSON
	Overview     store.Overview
	Back         string
}

func (s *Server) pre(w http.ResponseWriter, r *http.Request) {
	sc, err := s.sceneData(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	ov, err := s.Store.Overview(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, "pre", "layout", preData{Tab: "pre", Version: s.Version, Scene: sc, Overview: ov})
}

// lifeStages : la vie d'une faille, de l'annonce au déploiement du correctif.
var lifeStages = []string{store.StageAnnounced, store.StageExposed, store.StageUpstream, store.StageAvailable, store.StageDeployed}

// currentStage : l'indice dans lifeStages du constat le moins avancé (0 sans constat).
func currentStage(fs []store.Finding) int {
	cur := -1
	for _, f := range fs {
		st := f.Stage()
		i := slices.Index(lifeStages, st)
		if i < 0 && st == store.StageVerified {
			i = len(lifeStages) - 1
		}
		if i >= 0 && (cur < 0 || i < cur) {
			cur = i
		}
	}
	return max(cur, 0)
}
