package web

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

const historyDays = 30

type historyData struct {
	Tab, Version string
	Stats        store.HistoryStats
	Chart        historyChart
	Groups       []historyGroup
	Kind         string // filtre du journal : "", resolved, new, triage
	Period       string // 1, 7, 30 (jours) ou all
	Noise        bool
	Target       string
	More         string // adresse de la page suivante du journal
	Now          time.Time
}

type historyGroup struct {
	Day    time.Time
	Events []store.HistoryEvent
	Fixed  int
	New    int
}

// historyChart : un graphe SVG rendu côté serveur (la CSP interdit le script en ligne).
type historyChart struct {
	W, H, Base int
	Bars       []historyBar
	Line       string // polyline des failles ouvertes
	MaxCount   int
	MaxOpen    int
}

type historyBar struct {
	X, W        int
	NewY, NewH  int
	ResY, ResH  int
	Day         time.Time
	New, Res    int
	Open        int
	Triaged     int
	HasOpenData bool
}

// historique : ce qui a changé d'une analyse à l'autre, et les compteurs dans le temps.
func (s *Server) historique(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	d := historyData{Tab: "historique", Version: s.Version, Kind: q.Get("kind"), Period: q.Get("period"), Noise: q.Get("noise") == "1", Target: q.Get("target"), Now: time.Now()}
	switch d.Kind {
	case "", "resolved", store.EventNew, store.EventTriage:
	default:
		d.Kind = ""
	}
	if _, ok := map[string]bool{"1": true, "7": true, "30": true, "all": true}[d.Period]; !ok {
		d.Period = "7"
	}
	var err error
	if d.Stats, err = s.Store.HistoryStats(ctx, historyDays, time.Local); err != nil {
		s.fail(w, err)
		return
	}
	d.Chart = chartOf(d.Stats.Days)
	f := store.HistoryFilter{Kind: d.Kind, Noise: d.Noise, TargetID: d.Target, Limit: 200}
	f.Offset, _ = strconv.Atoi(q.Get("offset"))
	f.Offset = max(f.Offset, 0)
	if n, err := strconv.Atoi(d.Period); err == nil {
		f.Since = startOfDay(time.Now()).AddDate(0, 0, -(n - 1))
	}
	evs, more, err := s.Store.History(ctx, f)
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
		d.More = "/historique?" + next.Encode()
	}
	s.renderCached(w, r, "", "historique", "layout", d)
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

// chartOf dessine, par jour, les failles corrigées (vers le haut) et apparues (vers le bas),
// et la courbe des failles ouvertes.
func chartOf(days []store.HistoryDay) historyChart {
	c := historyChart{W: 720, H: 180, Base: 120}
	if len(days) == 0 {
		return c
	}
	for _, d := range days {
		c.MaxCount = max(c.MaxCount, d.New, d.Resolved)
		c.MaxOpen = max(c.MaxOpen, d.Open)
	}
	slot := c.W / len(days)
	up, down := c.Base-8, c.H-c.Base-4
	scale := func(n, room int) int {
		if c.MaxCount == 0 || n == 0 {
			return 0
		}
		return max(2, n*room/c.MaxCount)
	}
	var line []string
	for i, d := range days {
		b := historyBar{X: i*slot + slot/6, W: max(slot*2/3, 2), Day: d.Day, New: d.New, Res: d.Resolved, Open: d.Open, Triaged: d.Triaged, HasOpenData: d.Open >= 0}
		b.ResH = scale(d.Resolved, up)
		b.ResY = c.Base - b.ResH
		b.NewH = scale(d.New, down)
		b.NewY = c.Base + 1
		c.Bars = append(c.Bars, b)
		if d.Open >= 0 && c.MaxOpen > 0 {
			y := 8 + (c.Base-16)*(c.MaxOpen-d.Open)/c.MaxOpen
			line = append(line, fmt.Sprintf("%d,%d", b.X+b.W/2, y))
		}
	}
	if len(line) > 1 {
		for i, p := range line {
			if i > 0 {
				c.Line += " "
			}
			c.Line += p
		}
	}
	return c
}

// dayLabel : « aujourd'hui », « hier » ou « lundi 14 décembre ».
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
