package web

import (
	"cmp"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/store"
)

// Données des dessins d'Atlas (static/atlas.js) et des écrans qu'ajoute la bible de design :
// le pré (ce que dit le paysage), la palette ⌘K, le tiroir des alertes, le plan d'action
// complet et le pré en plein écran. Chaque dessin a son équivalent en texte dans la page.

// sevIndex range une gravité sur la rampe d'Atlas : 0 rangée, 1 basse … 4 critique.
func sevIndex(s string) int {
	switch s {
	case osv.Critical:
		return 4
	case osv.High:
		return 3
	case osv.Medium:
		return 2
	case osv.Low:
		return 1
	}
	return 0
}

func js(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

type part struct {
	V int `json:"v"`
	C int `json:"c"`
}

// ringScene : l'anneau carré des gravités, de la plus grave à la moins grave.
func ringScene(c store.Counts, caption string, size int) string {
	return js(map[string]any{
		"kind": "ring", "size": size, "caption": caption, "center": fmt.Sprint(c.Total()),
		"parts": []part{{c.Critical, 4}, {c.High, 3}, {c.Medium, 2}, {c.Low, 1}, {c.Unknown, 0}},
	})
}

// fusedScene : les gravités bout à bout dans une barre.
func fusedScene(c store.Counts, total int, dim bool) string {
	return js(map[string]any{
		"kind": "fused", "dim": dim, "total": total,
		"parts": []part{{c.Critical, 4}, {c.High, 3}, {c.Medium, 2}, {c.Low, 1}, {c.Unknown, 0}},
	})
}

// reliefData : la répartition des notes CVSS par demi-point, et la note la plus fréquente.
type reliefData struct {
	Scene string
	Bins  [20]int
	Mode  string // « 7,5 – 8 » : la marche la plus haute
	Above int    // notes ≥ 9
}

func reliefOf(fs []store.Finding) reliefData {
	var d reliefData
	for _, f := range fs {
		if f.Score <= 0 {
			continue
		}
		i := min(int(f.Score*2), 19)
		d.Bins[i]++
		if f.Score >= 9 {
			d.Above++
		}
	}
	best := -1
	for i, v := range d.Bins {
		if v > 0 && (best < 0 || v > d.Bins[best]) {
			best = i
		}
	}
	if best >= 0 {
		d.Mode = frNum(float64(best)/2, 1) + " – " + frNum(float64(best+1)/2, 1)
	}
	d.Scene = js(map[string]any{"kind": "relief", "bins": d.Bins})
	return d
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
	var first, last string
	if len(days) > 0 {
		first, last = shortDay(days[0].Day), shortDay(days[len(days)-1].Day)
	}
	return js(map[string]any{"kind": "line", "values": vals, "first": first, "last": last})
}

// waffleGroup : une famille de failles (un écosystème) et ses cases.
type waffleGroup struct {
	Name   string `json:"name"`
	N      int    `json:"n"`
	Cells  []int  `json:"cells"`
	Href   string `json:"href,omitempty"`
	Counts store.Counts
}

// waffleOf range les failles par famille, une case par faille (ou par lot quand il y en a
// trop pour rester lisible), de la plus grave à la moins grave.
func waffleOf(fs []store.Finding, maxCells int) (string, []waffleGroup, int) {
	idx := map[string]int{}
	var gs []waffleGroup
	for _, f := range fs {
		fam := family(f.Ecosystem)
		i, ok := idx[fam]
		if !ok {
			i = len(gs)
			idx[fam] = i
			gs = append(gs, waffleGroup{Name: fam})
		}
		gs[i].N++
		addSev(&gs[i].Counts, f.Severity)
	}
	slices.SortStableFunc(gs, func(a, b waffleGroup) int { return cmp.Compare(b.N, a.N) })
	total := len(fs)
	per := max(1, int(math.Ceil(float64(total)/float64(maxCells))))
	for i := range gs {
		c := gs[i].Counts
		for _, p := range []part{{c.Critical, 4}, {c.High, 3}, {c.Medium, 2}, {c.Low, 1}, {c.Unknown, 0}} {
			for k := 0; k < (p.V+per-1)/per; k++ {
				gs[i].Cells = append(gs[i].Cells, p.C)
			}
		}
	}
	if len(gs) > 8 { // les petites familles ensemble
		rest := waffleGroup{Name: "autres"}
		for _, g := range gs[7:] {
			rest.N += g.N
			rest.Cells = append(rest.Cells, g.Cells...)
		}
		slices.SortStableFunc(rest.Cells, func(a, b int) int { return cmp.Compare(b, a) })
		gs = append(gs[:7], rest)
	}
	return js(map[string]any{"kind": "waffle", "groups": gs}), gs, per
}

// family : le nom court d'un écosystème (« Debian:12 » → « Debian »).
func family(eco string) string {
	if i := strings.IndexAny(eco, ":"); i > 0 {
		eco = eco[:i]
	}
	if eco == "" {
		return "inconnu"
	}
	return eco
}

// stepsScene : la jauge en paliers (24 marches) d'une part.
func stepsScene(value float64, c int) string {
	return js(map[string]any{"kind": "steps", "value": value, "c": c})
}

// ---- /scene : ce que dit le pré

type sceneSilent struct {
	Name string `json:"name"`
	Days int    `json:"days"`
}

type sceneJSON struct {
	Critical int           `json:"critical"` // failles critiques pertinentes ouvertes (écrit, pas dessiné)
	Urgent   int           `json:"urgent"`   // lanternes : une par geste urgent du plan d'action
	Running  bool          `json:"running"`  // lucioles : une collecte est en cours
	Fog      int           `json:"fog"`      // brume : jours de silence du serveur le plus muet
	Silent   []sceneSilent `json:"silent"`
	LastFix  string        `json:"last_fix"` // étoile filante : la dernière faille éteinte
	Alerts   int           `json:"alerts"`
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
	nodes, err := s.Store.Nodes(ctx)
	if err != nil {
		return d, err
	}
	now := time.Now()
	for _, n := range nodes {
		if n.Silent(now) {
			days := max(1, int(now.Sub(n.LastSeen).Hours()/24))
			if n.LastSeen.IsZero() {
				days = 1
			}
			d.Silent = append(d.Silent, sceneSilent{n.Name, days})
			d.Fog = max(d.Fog, days)
		}
	}
	evs, _, err := s.Store.History(ctx, store.HistoryFilter{Kind: "resolved", Limit: 1})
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
	return d, nil
}

func (s *Server) scene(w http.ResponseWriter, r *http.Request) {
	d, err := s.sceneData(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(d)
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
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
}

// ---- /alertes : le tiroir

type alertItem struct {
	Level string // crit, haute, moy, basse, info
	Title string
	Text  string
	Href  string
	Link  string
}

func (s *Server) alertItems(r *http.Request) ([]alertItem, error) {
	ctx := r.Context()
	var out []alertItem
	now := time.Now()
	st, err := s.statusData(r)
	if err != nil {
		return nil, err
	}
	if st.Last != nil && st.Last.Status != "ok" && !st.Running {
		out = append(out, alertItem{"crit", "La dernière analyse a échoué", "Terminée " + ago(st.Last.FinishedAt) + " : les résultats ne sont plus à jour.", "/", "Voir l'état"})
	}
	if st.Run != nil && st.Run.Stalled {
		out = append(out, alertItem{"haute", "L'analyse en cours ne donne plus signe de vie", "Le collecteur semble bloqué : journalctl -u argonis-collector.", "/", "Voir l'état"})
	}
	nodes, err := s.Store.Nodes(ctx)
	if err != nil {
		return nil, err
	}
	for _, n := range nodes {
		if n.Silent(now) {
			out = append(out, alertItem{"haute", n.Name + " est muette", "Rien reçu depuis " + ago(n.LastSeen) + " : son inventaire n'est plus à jour.", "/parametres?tab=cluster", "Machines"})
		}
	}
	sigs, err := s.Store.IntrusionSignals(ctx, "", false)
	if err != nil {
		return nil, err
	}
	if n := len(sigs); n > 0 {
		lvl := "haute"
		for _, g := range sigs {
			if g.Severity == "critique" {
				lvl = "crit"
			}
		}
		out = append(out, alertItem{lvl, count(n, "signal d'intrusion ouvert", "signaux d'intrusion ouverts"), sigs[0].Node + " : " + sigs[0].Title, "/intrusions", "Intrusions"})
	}
	evs, _, err := s.Store.History(ctx, store.HistoryFilter{Since: now.Add(-24 * time.Hour), Kind: store.EventNew, Limit: 500})
	if err != nil {
		return nil, err
	}
	crit, kev := 0, 0
	for _, e := range evs {
		if e.Severity == osv.Critical {
			crit++
		}
		if e.KEV {
			kev++
		}
	}
	if crit > 0 {
		out = append(out, alertItem{"crit", count(crit, "faille critique apparue", "failles critiques apparues") + " en 24 h", "Une lanterne de plus dans le pré pour chacune.", "/failles?severity=CRITICAL&since=1#findings", "Les voir"})
	}
	if kev > 0 {
		out = append(out, alertItem{"crit", count(kev, "faille exploitée apparue", "failles exploitées apparues") + " en 24 h", "Catalogue KEV de la CISA : exploitée en conditions réelles.", "/failles?kev=1&since=1#findings", "Les voir"})
	}
	ann, err := s.Store.Announcements(ctx, true, 20)
	if err != nil {
		return nil, err
	}
	recent := 0
	for _, a := range ann {
		if now.Sub(a.When()) < 7*24*time.Hour {
			recent++
		}
	}
	if recent > 0 {
		out = append(out, alertItem{"moy", count(recent, "pré-annonce vous concerne", "pré-annonces vous concernent"), "Annoncées ces 7 derniers jours, avant les versions touchées.", "/veille", "Veille"})
	}
	if !s.NoSelfUpdate {
		upd, err := s.updateData(r)
		if err != nil {
			return nil, err
		}
		if upd.Available {
			out = append(out, alertItem{"info", "Argonis " + upd.Latest + " est disponible", "Installée : " + upd.Version + ".", "/parametres?tab=updates", "Mettre à jour"})
		}
	}
	return out, nil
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
	Tab, Version string
	Plan         store.ActionPlan
	Ready        []store.Action
	Groups       []actionGroup
	Kinds        []kindCount
	Kind         string
	Before       int // failles distinctes sur les cibles touchées
	After        int
	Steps        string // jauge : la part des failles à traiter que le plan corrige
	Overview     store.Overview
}

type kindCount struct {
	Kind, Label string
	N           int
}

var actionKindLabels = map[string]string{
	store.ActHost: "paquets de l'hôte", store.ActImage: "image plus récente", store.ActRebuild: "reconstruire",
	store.ActDep: "dépendance directe", store.ActDeps: "dépendances indirectes", store.ActMitigate: "réduire l'exposition",
}

func (s *Server) correctifs(w http.ResponseWriter, r *http.Request) {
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
	d := correctifsData{Tab: "correctifs", Version: s.Version, Plan: plan, Kind: r.URL.Query().Get("kind"), Overview: ov}
	counts := map[string]int{}
	var rest []store.Action
	for _, a := range plan.Actions {
		counts[a.Kind]++
		if d.Kind != "" && a.Kind != d.Kind {
			continue
		}
		if a.ReadyToMerge() {
			d.Ready = append(d.Ready, a)
			continue
		}
		rest = append(rest, a)
	}
	for _, k := range []string{store.ActHost, store.ActImage, store.ActRebuild, store.ActDep, store.ActDeps, store.ActMitigate} {
		if counts[k] > 0 {
			d.Kinds = append(d.Kinds, kindCount{k, actionKindLabels[k], counts[k]})
		}
	}
	// Urgentes d'abord, puis par projet.
	var urgent, other []store.Action
	for _, a := range rest {
		if a.Urgent {
			urgent = append(urgent, a)
		} else {
			other = append(other, a)
		}
	}
	if len(urgent) > 0 {
		d.Groups = append(d.Groups, actionGroup{Project: "Maintenant", Actions: urgent})
		for _, a := range urgent {
			d.Groups[0].Fixes += a.Fixes
		}
	}
	d.Groups = append(d.Groups, groupActions(other)...)
	open := plan.Open
	if open > 0 {
		d.Steps = stepsScene(float64(plan.Fixable)/float64(open), 1)
	} else {
		d.Steps = stepsScene(0, 1)
	}
	s.renderCached(w, r, key, "correctifs", "layout", d)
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

// relevantFindings : toutes les failles pertinentes, pour les dessins (relief, gaufre).
func (s *Server) relevantFindings(r *http.Request) ([]store.Finding, error) {
	return s.Store.Findings(r.Context(), store.FindingFilter{Relevance: relevance.Relevant, Limit: 200000})
}

func addSev(c *store.Counts, sev string) {
	switch sev {
	case osv.Critical:
		c.Critical++
	case osv.High:
		c.High++
	case osv.Medium:
		c.Medium++
	case osv.Low:
		c.Low++
	default:
		c.Unknown++
	}
}

// lifeScene : la vie d'une faille, de l'annonce au déploiement du correctif. L'étape courante
// est celle du constat le moins avancé : c'est lui qui reste à faire.
var lifeStages = []string{store.StageAnnounced, store.StageExposed, store.StageUpstream, store.StageAvailable, store.StageDeployed}

func lifeScene(fs []store.Finding, published time.Time, sev string) (string, string) {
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
	if cur < 0 {
		cur = 0
	}
	labels := make([]string, len(lifeStages))
	for i, st := range lifeStages {
		labels[i] = store.StageLabel(st)
	}
	since := ""
	if !published.IsZero() {
		since = "publiée le " + shortDay(published) + " " + fmt.Sprint(published.Year())
	}
	return js(map[string]any{"kind": "life", "stages": labels, "current": cur, "c": max(sevIndex(sev), 2), "since": since}), labels[cur]
}

// pathScene : le chemin d'exposition du constat le plus prioritaire, de dehors jusqu'au
// code vulnérable.
func pathScene(fs []store.Finding, vulnID, impactLabel string) (string, string) {
	if len(fs) == 0 {
		return "", ""
	}
	f := fs[0]
	type node struct {
		Label string `json:"label"`
		Sub   string `json:"sub"`
		C     string `json:"c"`
	}
	name := f.TargetName
	if f.CoolifyName != "" {
		name = f.CoolifyName
	}
	var ns []node
	if f.Exposed {
		ns = append(ns, node{"Internet", "port public ou domaine", "net"})
	} else {
		ns = append(ns, node{"Réseau interne", "aucun port public connu", ""})
	}
	ns = append(ns, node{name, f.Node, map[bool]string{true: "net", false: ""}[f.Exposed]},
		node{f.Package + " " + f.Version, family(f.Ecosystem), "warn"},
		node{vulnID, impactLabel, "crit"})
	text := ns[0].Label + " → " + name + " → " + f.Package + " " + f.Version + " → " + vulnID
	return js(map[string]any{"kind": "path", "nodes": ns}), text
}
