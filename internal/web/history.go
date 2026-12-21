package web

import (
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/store"
)

const historyDays = 30

type historyData struct {
	fleetWide

	Tab, Version string
	Stats        store.HistoryStats
	Urgent       int    // gestes urgents du plan d'action : le même total que l'aperçu et À faire
	Frieze       string // scène des metasquares (JSON), voir static/atlas.js
	Groups       []historyGroup
	Kind         string    // filtre du journal : "", resolved, new, triage
	Period       string    // 1, 7, 30 (jours) ou all
	Day          time.Time // un jour choisi sur la frise (zéro : la période)
	Noise        bool
	Target       string
	More         string // adresse de la page suivante du journal
}

// With : l'adresse du journal avec un filtre changé, les autres gardés. Choisir une période
// quitte le jour choisi, et inversement.
func (d historyData) With(key, val string) string {
	v := map[string]string{"kind": d.Kind, paramPeriod: d.Period, "target": d.Target}
	if d.Noise {
		v["noise"] = "1"
	}
	if !d.Day.IsZero() {
		v["day"], v[paramPeriod] = d.Day.Format(time.DateOnly), ""
	}
	v[key] = val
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
	if enc := q.Encode(); enc != "" {
		return "/historique?" + enc + "#journal"
	}
	return "/historique#journal"
}

type historyPeriod struct{ Value, Label string }

var historyPeriods = []historyPeriod{{"1", "Aujourd'hui"}, {"7", "7 jours"}, {"30", "30 jours"}, {periodAll, "Tout"}}

type historyGroup struct {
	Day    time.Time
	Events []store.HistoryEvent
	Fixed  int
	New    int
}

// historique : ce qui a changé d'une analyse à l'autre, et les compteurs dans le temps.
func (s *Server) historique(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	d := historyData{fleetWide: s.remembered(r), Tab: pageHistorique, Version: s.Version, Kind: q.Get("kind"), Period: q.Get(paramPeriod), Noise: q.Get("noise") == "1", Target: q.Get("target")}
	switch d.Kind {
	case "", "resolved", store.EventNew, store.EventTriage:
	default:
		d.Kind = ""
	}
	if _, ok := map[string]bool{"1": true, "7": true, "30": true, periodAll: true}[d.Period]; !ok {
		d.Period = "7"
	}
	if day, err := time.ParseInLocation(time.DateOnly, q.Get("day"), time.Local); err == nil {
		d.Day, d.Period = day, ""
	}
	var err error
	if d.Stats, err = s.Store.HistoryStats(ctx, store.ScopeOf(ctx), historyDays, time.Local); err != nil {
		s.fail(w, err)
		return
	}
	plan, err := s.Store.Actions(ctx, "", "")
	if err != nil {
		s.fail(w, err)
		return
	}
	d.Urgent = plan.Urgent
	d.Frieze = friezeScene(d, d.Stats.Days)
	f := store.HistoryFilter{Kind: d.Kind, Noise: d.Noise, TargetID: d.Target, Limit: 200}
	f.Offset, _ = strconv.Atoi(q.Get("offset"))
	f.Offset = max(f.Offset, 0)
	if !d.Day.IsZero() {
		f.Since, f.Until = d.Day, d.Day.AddDate(0, 0, 1)
	} else if n, err := strconv.Atoi(d.Period); err == nil {
		f.Since = startOfDay(time.Now()).AddDate(0, 0, -(n - 1))
	}
	evs, more, err := s.Store.History(ctx, store.ScopeOf(ctx), f)
	if err != nil {
		s.fail(w, err)
		return
	}
	d.Groups = groupByDay(evs)
	if more {
		next := url.Values{}
		for k, v := range q {
			next[k] = v
		}
		next.Set("offset", strconv.Itoa(f.Offset+len(evs)))
		d.More = "/historique?" + next.Encode() + "#journal"
	}
	s.renderCached(w, r, "", pageHistorique, "layout", d)
}

func startOfDay(t time.Time) time.Time {
	t = t.Local()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.Local)
}

func groupByDay(evs []store.HistoryEvent) []historyGroup {
	var out []historyGroup
	for _, e := range evs {
		day := startOfDay(e.At)
		if len(out) == 0 || !out[len(out)-1].Day.Equal(day) {
			out = append(out, historyGroup{Day: day})
		}
		g := &out[len(out)-1]
		g.Events = append(g.Events, e)
		switch {
		case e.Resolves():
			g.Fixed++
		case e.Kind == store.EventNew:
			g.New++
		}
	}
	return out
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
func friezeScene(d historyData, hist []store.HistoryDay) string {
	out := make([]friezeDay, len(hist))
	for i, h := range hist {
		tip := dayLabel(h.Day) + " · " + count(h.Resolved, "traitée", "traitées") + ", " + count(h.New, "nouvelle", "nouvelles")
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
