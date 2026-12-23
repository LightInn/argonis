package web

import (
	"cmp"
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/export"
	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/store"
)

const historyDays = 30

// oldUrgentDays : au-delà, une faille urgente encore ouverte est dite en tête de page.
const oldUrgentDays = 7

// historyShown : entrées du journal par page.
const historyShown = 100

type historyData struct {
	fleetWide
	historyQuery

	Tab, Version string
	Stats        store.HistoryStats
	Urgent       int // gestes urgents du plan d'action : le même total que l'aperçu et À faire
	Old          store.OldUrgent
	Frieze       string // scène des metasquares (JSON), voir static/atlas.js
	Curve        historyCurve
	Delays       []store.FixDelay
	Groups       []historyGroup
	More         string // adresse de la page suivante du journal

	// Choix des filtres.
	Nodes, Projects []string
	Folders         []store.Folder
	Bar             historyBar
}

// historyQuery : les filtres du journal, tels que l'adresse les porte.
type historyQuery struct {
	Kind     string    // "", resolved, new, triage, other
	Period   string    // 1, 7, 30, 90 (jours) ou all
	Day      time.Time // un jour choisi sur la frise (zéro : la période)
	Noise    bool
	Target   string
	Query    string
	Severity string
	KEV      bool
	Node     string
	Project  string
	Package  string
	Folder   string
	Days     string // jours de la courbe : 30 (défaut) ou 90
}

// historyQueryFrom lit les filtres ; une valeur inconnue vaut l'absence de filtre.
func historyQueryFrom(q url.Values) historyQuery {
	d := historyQuery{
		Kind: q.Get("kind"), Period: q.Get(paramPeriod), Noise: q.Get(paramNoise) == "1", Target: q.Get(paramTarget), Query: strings.TrimSpace(q.Get("q")),
		Severity: strings.ToUpper(q.Get(paramSeverity)), KEV: q.Get(paramKEV) == "1", Node: q.Get(paramNode), Project: q.Get(paramProject), Package: q.Get(paramPackage), Folder: q.Get(paramFolder),
	}
	if !store.HistoryKind(d.Kind) {
		d.Kind = ""
	}
	if !slices.ContainsFunc(historyPeriods, func(p historyPeriod) bool { return p.Value == d.Period }) {
		d.Period = "7"
	}
	if !slices.Contains(osv.Severities, d.Severity) {
		d.Severity = ""
	}
	if q.Get(paramCurve) == "90" {
		d.Days = "90"
	}
	if day, err := time.ParseInLocation(time.DateOnly, q.Get("day"), time.Local); err == nil {
		d.Day, d.Period = day, ""
	}
	return d
}

// filter : les mêmes filtres, pour la base.
func (d historyQuery) filter() store.HistoryFilter {
	f := store.HistoryFilter{
		Kind: d.Kind, Noise: d.Noise, TargetID: d.Target, Query: d.Query, Severity: d.Severity, KEV: d.KEV, Node: d.Node, Project: d.Project, Package: d.Package,
	}
	if !d.Day.IsZero() {
		f.Since, f.Until = d.Day, d.Day.AddDate(0, 0, 1)
	} else if n, err := strconv.Atoi(d.Period); err == nil {
		f.Since = startOfDay(time.Now()).AddDate(0, 0, -(n - 1))
	}
	return f
}

// scoped : le contexte restreint au dossier demandé par l'adresse. Le dossier mémorisé par les
// autres pages ne s'applique pas ici, et celui-ci n'est pas mémorisé.
func (d historyQuery) scoped(ctx context.Context) context.Context {
	if d.Folder == "" {
		return ctx
	}
	return store.WithFolder(ctx, d.Folder)
}

// Filtered : un filtre autre que le genre et la période.
func (d historyQuery) Filtered() bool {
	return d.Query != "" || d.Severity != "" || d.KEV || d.Node != "" || d.Project != "" || d.Package != "" || d.Folder != "" || d.Target != ""
}

// values : les filtres en paramètres d'adresse, sans ceux qui valent le défaut ; key prend la
// valeur val. Choisir une période quitte le jour choisi, et inversement.
func (d historyQuery) values(key, val string) url.Values {
	v := map[string]string{
		"kind": d.Kind, paramPeriod: d.Period, paramTarget: d.Target, "q": d.Query, paramSeverity: strings.ToLower(d.Severity),
		paramNode: d.Node, paramProject: d.Project, paramPackage: d.Package, paramFolder: d.Folder, paramCurve: d.Days,
	}
	if d.Noise {
		v[paramNoise] = "1"
	}
	if d.KEV {
		v[paramKEV] = "1"
	}
	if !d.Day.IsZero() {
		v["day"], v[paramPeriod] = d.Day.Format(time.DateOnly), ""
	}
	if key != "" {
		v[key] = val
	}
	switch {
	case key == paramPeriod:
		v["day"] = ""
	case key == "day" && val != "":
		v[paramPeriod] = ""
	}
	q := url.Values{}
	for k, s := range v {
		if s != "" && (k != paramPeriod || s != "7") {
			q.Set(k, s)
		}
	}
	return q
}

// With : l'adresse du journal avec un filtre changé, les autres gardés.
func (d historyQuery) With(key, val string) string {
	if enc := d.values(key, val).Encode(); enc != "" {
		return "/historique?" + enc + "#journal"
	}
	return "/historique#journal"
}

// Cleared : le journal sans recherche ni filtre ; genre, période et bruit restent.
func (d historyQuery) Cleared() string {
	return historyQuery{Kind: d.Kind, Period: d.Period, Day: d.Day, Noise: d.Noise, Days: d.Days}.With("", "")
}

// Export : le fichier de la période et des filtres affichés.
func (d historyQuery) Export(format, sep string) string {
	q := d.values(paramCurve, "")
	q.Set("format", format)
	if sep != "" {
		q.Set("sep", sep)
	}
	return pathHistoryExport + "?" + q.Encode()
}

const (
	pathHistoryExport = "/historique/export"
	pathHistoryDetail = "/historique/detail"
	pathTimeline      = "/historique/frise"

	paramTarget  = "target"
	paramNode    = "node"
	paramProject = "project"
	paramPackage = "package"
	paramCurve   = "courbe"
)

func (s *Server) historyRoutes() []route {
	return []route{
		{"GET /historique", s.historique},
		{"GET " + pathHistoryDetail, s.historyDetail},
		{"GET " + pathHistoryExport, s.exportHistory},
		{"GET " + pathTimeline, s.scoped(s.timeline)},
	}
}

type historyPeriod struct{ Value, Label string }

var historyPeriods = []historyPeriod{{"1", "Aujourd'hui"}, {"7", "7 jours"}, {"30", "30 jours"}, {"90", "90 jours"}, {periodAll, labelAll}}

type historyGroup struct {
	Day     time.Time
	Entries []historyEntry
	Fixed   int
	New     int
	Why     string // ce qui explique le jour, quand une cause y pèse la moitié
}

// historyEntry : une ligne du journal ; Detail charge ses failles quand on la déplie.
type historyEntry struct {
	store.HistoryGroup

	Detail string
}

// historyCurve : les relevés de chaque soir, une ligne par nombre.
type historyCurve struct {
	Days                  int
	Ready                 bool // au moins deux relevés
	Relevant, Urgent, KEV string
	NowRelevant, NowUrgent, NowKEV,
	WasRelevant, WasUrgent, WasKEV int // aujourd'hui et au premier relevé de la courbe
}

// historique : ce qui a changé d'une analyse à l'autre, et les compteurs dans le temps.
func (s *Server) historique(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	d := historyData{fleetWide: s.remembered(r), historyQuery: historyQueryFrom(q), Tab: pageHistorique, Version: s.Version}
	if d.Folder != "" {
		d.fleetWide = fleetWide{} // la page montre ce dossier : rien n'est ignoré
	}
	ctx := d.scoped(r.Context())
	if err := s.historyNumbers(ctx, &d); err != nil {
		s.fail(w, err)
		return
	}
	d.Frieze = friezeScene(d.historyQuery, d.Stats.Days)
	f := d.filter()
	f.Limit = historyShown
	f.Offset, _ = strconv.Atoi(q.Get(paramOffset))
	f.Offset = max(f.Offset, 0)
	entries, more, err := s.Store.HistoryJournal(ctx, store.ScopeOf(ctx), f)
	if err != nil {
		s.fail(w, err)
		return
	}
	d.Groups = groupByDay(d.historyQuery, entries)
	d.Bar = d.bar()
	if more {
		next := d.values("", "")
		next.Set(paramOffset, strconv.Itoa(f.Offset+len(entries)))
		d.More = "/historique?" + next.Encode() + "#journal"
	}
	s.renderCached(w, r, "", pageHistorique, "layout", d)
}

// historyNumbers lit les compteurs, les courbes et les choix de filtres.
func (s *Server) historyNumbers(ctx context.Context, d *historyData) (err error) {
	sc := store.ScopeOf(ctx)
	if d.Stats, err = s.Store.HistoryStats(ctx, sc, historyDays, time.Local); err != nil {
		return err
	}
	plan, err := s.Store.Actions(ctx, "", "")
	if err != nil {
		return err
	}
	d.Urgent = plan.Urgent
	if d.Old, err = s.Store.HistoryOldUrgent(ctx, sc, oldUrgentDays); err != nil {
		return err
	}
	n := historyDays
	if d.Days != "" {
		n = 90
	}
	pts, err := s.Store.HistoryCurve(ctx, sc, n, time.Local)
	if err != nil {
		return err
	}
	d.Curve = curveOf(n, pts)
	if d.Delays, err = s.Store.HistoryFixDelays(ctx, sc, startOfDay(time.Now()).AddDate(0, 0, -(n-1))); err != nil {
		return err
	}
	if d.Projects, err = s.Store.HistoryProjects(ctx, sc); err != nil {
		return err
	}
	if d.Folders, err = s.Store.Folders(ctx, store.WholeFleet); err != nil {
		return err
	}
	nodes, err := s.Store.Nodes(ctx, store.WholeFleet)
	for i := range nodes {
		d.Nodes = append(d.Nodes, nodes[i].Name)
	}
	return err
}

// curveOf prépare les trois courbes : pertinentes, urgentes, exploitées.
func curveOf(n int, pts []store.HistoryPoint) historyCurve {
	c := historyCurve{Days: n}
	if len(pts) < 2 {
		return c
	}
	first, last := pts[0], pts[len(pts)-1]
	c.Ready = true
	c.NowRelevant, c.NowUrgent, c.NowKEV = last.Relevant, last.Urgent, last.KEV
	c.WasRelevant, c.WasUrgent, c.WasKEV = first.Relevant, first.Urgent, first.KEV
	scene := func(tone string, of func(store.HistoryPoint) int) string {
		vals := make([]int, len(pts))
		for i, p := range pts {
			vals[i] = of(p)
		}
		return lineOf(vals, first.Day, last.Day, map[string]any{"h": 110, "tone": tone})
	}
	c.Relevant = scene("blue", func(p store.HistoryPoint) int { return p.Relevant })
	c.Urgent = scene("haute", func(p store.HistoryPoint) int { return p.Urgent })
	c.KEV = scene("crit", func(p store.HistoryPoint) int { return p.KEV })
	return c
}

// historyDetailShown : failles montrées au dépliage d'une entrée ; l'export les a toutes.
const historyDetailShown = 200

// detailURL : l'adresse des failles d'une entrée ("" : rien de plus à montrer).
func detailURL(d historyQuery, g *store.HistoryGroup) string {
	if g.IsLog() || g.Kind == store.EventTriage || g.Count < 2 || g.VulnID == "" {
		return ""
	}
	q := url.Values{}
	for k, v := range map[string]string{
		"at": g.At.UTC().Format(time.RFC3339), "of": g.Kind, "cause": g.Cause, "on": g.TargetID, "pkg": g.Package, "from": g.Version, "to": g.ToVersion,
		"q": d.Query, paramSeverity: strings.ToLower(d.Severity), paramNode: d.Node, paramProject: d.Project, paramPackage: d.Package, paramTarget: d.Target, paramFolder: d.Folder,
	} {
		if v != "" {
			q.Set(k, v)
		}
	}
	if d.KEV {
		q.Set(paramKEV, "1")
	}
	if d.Noise {
		q.Set(paramNoise, "1")
	}
	return pathHistoryDetail + "?" + q.Encode()
}

type historyDetailData struct {
	Events []store.HistoryEvent
	More   bool
	// OneTarget, OnePackage : dits une fois sur l'entrée, pas sur chaque ligne.
	OneTarget, OnePackage bool
}

// historyDetail : les failles d'une entrée du journal, chargées à son dépliage.
func (s *Server) historyDetail(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	d := historyQueryFrom(q)
	g := store.HistoryGroup{
		At: store.ParseTime(q.Get("at")), Kind: q.Get("of"), Cause: q.Get("cause"), TargetID: q.Get("on"),
		Package: q.Get("pkg"), Version: q.Get("from"), ToVersion: q.Get("to"),
	}
	f := d.filter()
	f.Since, f.Until, f.Kind, f.Of, f.Limit = time.Time{}, time.Time{}, g.Kind, &g, historyDetailShown
	ctx := d.scoped(r.Context())
	evs, more, err := s.Store.History(ctx, store.ScopeOf(ctx), f)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, "partials", "histdetail", historyDetailData{Events: evs, More: more, OneTarget: g.TargetID != "", OnePackage: g.Package != ""})
}

// timelineShown : entrées de la frise d'une faille ou d'une cible.
const timelineShown = 60

type timelineData struct {
	Entries []store.HistoryGroup
	More    bool
	Vuln    bool   // la frise d'une faille : ses lignes disent la cible, pas la faille
	All     string // le journal entier de la cible
}

// timeline : la frise d'une faille ou d'une cible, chargée quand on la déplie (elle ne dépend pas
// de l'instantané des constats, que la page garde en cache).
func (s *Server) timeline(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.HistoryFilter{VulnID: q.Get("vuln"), TargetID: q.Get(paramTarget), Limit: timelineShown}
	if (f.VulnID == "") == (f.TargetID == "") {
		http.Error(w, "vuln ou target", http.StatusBadRequest)
		return
	}
	d := timelineData{Vuln: f.VulnID != ""}
	if !d.Vuln {
		d.All = historyQuery{Target: f.TargetID, Period: periodAll, Noise: true}.With("", "")
	}
	var err error
	if d.Entries, d.More, err = s.Store.HistoryTimeline(r.Context(), store.ScopeOf(r.Context()), f); err != nil {
		s.fail(w, err)
		return
	}
	if d.Vuln { // la page dit déjà laquelle : une ligne dit où
		for i := range d.Entries {
			e := &d.Entries[i]
			e.VulnID, e.Severity, e.Count, e.KEV = "", "", 0, 0
		}
	}
	s.render(w, "partials", "timeline", d)
}

// exportHistory : le journal de la période et des filtres affichés, une ligne par événement.
func (s *Server) exportHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	format := cmp.Or(q.Get("format"), export.FormatCSV)
	if format != export.FormatCSV && format != export.FormatJSON {
		http.Error(w, "format : csv ou json", http.StatusBadRequest)
		return
	}
	sep, err := export.ParseSep(q.Get("sep"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	d := historyQueryFrom(q)
	ctx := d.scoped(r.Context())
	f := d.filter()
	f.Limit = export.NoLimit
	evs, _, err := s.Store.History(ctx, store.ScopeOf(ctx), f)
	if err != nil {
		s.fail(w, err)
		return
	}
	logs, err := s.Store.HistoryLog(ctx, store.ScopeOf(ctx), f)
	if err != nil {
		s.fail(w, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", export.ContentType(format))
	h.Set("Content-Disposition", `attachment; filename="argonis-historique-`+time.Now().Format(time.DateOnly)+"."+format+`"`)
	h.Set("Cache-Control", "no-store")
	if err := export.History(w, format, sep, evs, logs); err != nil {
		slog.Warn("export de l'historique", "erreur", err)
	}
}

func startOfDay(t time.Time) time.Time {
	t = t.Local()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.Local)
}

func groupByDay(d historyQuery, entries []store.HistoryGroup) []historyGroup {
	var out []historyGroup
	for i := range entries {
		e := &entries[i]
		day := startOfDay(e.At)
		if len(out) == 0 || !out[len(out)-1].Day.Equal(day) {
			out = append(out, historyGroup{Day: day})
		}
		g := &out[len(out)-1]
		g.Entries = append(g.Entries, historyEntry{HistoryGroup: *e, Detail: detailURL(d, e)})
		switch {
		case e.Resolves():
			g.Fixed += e.Relevant
		case e.Kind == store.EventNew:
			g.New += e.Relevant
		}
	}
	for i := range out {
		out[i].Why = whyDay(&out[i])
	}
	return out
}

// spike : à partir de ce nombre de nouvelles, un jour dit ce qui l'explique.
const spike = 20

// whyDay explique un pic : l'entrée qui pèse au moins la moitié des failles apparues ce jour-là,
// failles déjà connues d'une cible ajoutée comprises.
func whyDay(g *historyGroup) string {
	total, top := 0, -1
	for i := range g.Entries {
		e := &g.Entries[i]
		if e.Resolves() || e.IsLog() || e.Kind == store.EventTriage {
			continue
		}
		total += e.Relevant
		if top < 0 || e.Relevant > g.Entries[top].Relevant {
			top = i
		}
	}
	if total < spike || 2*g.Entries[top].Relevant < total {
		return ""
	}
	e := &g.Entries[top]
	n := strconv.Itoa(e.Relevant) + " venues "
	switch e.Kind {
	case store.EventAdded:
		if e.Cause == store.CauseBack {
			return n + "du retour de " + e.TargetName
		}
		return n + "de la première analyse de " + e.TargetName
	case store.EventWidened:
		return n + "de la mise à jour d'Argonis"
	}
	if e.Package == "" {
		return n + "de " + e.TargetName
	}
	return n + "de " + e.Package
}

type friezeDay struct {
	Res   int    `json:"res"`
	New   int    `json:"new"`
	Color string `json:"c"` // jeton de la gravité la plus haute des nouvelles
	Tip   string `json:"tip"`
	Href  string `json:"href"`
	On    bool   `json:"on,omitempty"`
}

// friezeScene : la frise des 30 jours, une colonne par jour. Les traitées montent en vert
// (corrigé), les nouvelles descendent dans la couleur de leur gravité la plus haute ; les deux
// colonnes d'un même jour se touchent et fusionnent (theme-atlas.md § 6 : « même jour »).
func friezeScene(d historyQuery, hist []store.HistoryDay) string {
	out := make([]friezeDay, len(hist))
	for i, h := range hist {
		tip := dayLabel(h.Day) + " · " + count(h.Resolved, "traitée", "traitées") + ", " + count(h.New, "nouvelle", "nouvelles")
		if h.Known > 0 {
			tip += ", " + count(h.Known, "de plus venue", "de plus venues") + " avec " + knownFrom(h.Added)
		}
		if h.Triaged > 0 {
			tip += ", " + count(h.Triaged, "décision", "décisions")
		}
		if h.Open >= 0 {
			tip += " · " + strconv.Itoa(h.Open) + " à traiter le soir"
		}
		out[i] = friezeDay{
			Res: h.Resolved, New: h.New, Color: sevToken(h.NewSeverity), Tip: tip,
			Href: d.With("day", h.Day.Format(time.DateOnly)), On: !d.Day.IsZero() && h.Day.Equal(d.Day),
		}
	}
	first := ""
	if len(hist) > 0 {
		first = shortDay(hist[0].Day)
	}
	return js(map[string]any{"kind": "frieze", "days": out, "first": first, "last": "aujourd'hui"})
}

// knownFrom : d'où viennent des failles qui ne sont pas nouvelles.
func knownFrom(added int) string {
	if added > 0 {
		return count(added, "cible ajoutée", "cibles ajoutées")
	}
	return "la mise à jour d'Argonis"
}

func count(n int, one, many string) string {
	if n > 1 {
		return strconv.Itoa(n) + " " + many
	}
	return strconv.Itoa(n) + " " + one
}

// sevToken : le jeton de couleur d'une gravité (theme-atlas.md § 2).
func sevToken(sev string) string {
	switch sev {
	case osv.Critical:
		return "rose"
	case osv.High:
		return "orange"
	case osv.Medium:
		return "gold"
	case osv.Low:
		return "sage"
	}
	return "stone"
}

// dayLabel : « Aujourd'hui », « Hier » ou « Lundi 14 décembre ».
func dayLabel(t time.Time) string {
	today := startOfDay(time.Now())
	switch d := startOfDay(t); {
	case d.Equal(today):
		return "Aujourd'hui"
	case d.Equal(today.AddDate(0, 0, -1)):
		return "Hier"
	default:
		return frWeekdays[d.Weekday()] + " " + strconv.Itoa(d.Day()) + " " + frMonths[d.Month()-1]
	}
}

// shortDay : « 17 nov. », le repère de gauche de la frise.
func shortDay(t time.Time) string {
	m := []rune(frMonths[t.Month()-1])
	if len(m) > 4 {
		return strconv.Itoa(t.Day()) + " " + string(m[:3]) + "."
	}
	return strconv.Itoa(t.Day()) + " " + string(m)
}

var (
	frWeekdays = [...]string{"Dimanche", "Lundi", "Mardi", "Mercredi", "Jeudi", "Vendredi", "Samedi"}
	frMonths   = [...]string{"janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre"}
)

// days écrit une durée en jours (« moins d'un jour », « 3 j »).
func days(d time.Duration) string {
	switch {
	case d <= 0:
		return "—"
	case d < 24*time.Hour:
		return "moins d'un jour"
	}
	return strconv.Itoa(int(d.Hours()/24+0.5)) + " j"
}
