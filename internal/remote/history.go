package remote

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// History est l'historique de l'API : ce qui a changé d'une analyse à l'autre (la page
// Historique du dashboard, voir store.History et store.HistoryStats).
type History struct {
	Since           string         `json:"since"` // début du suivi (vide : pas encore d'analyse suivie)
	Today           HistoryTotals  `json:"today"`
	Week            HistoryTotals  `json:"week"`
	Month           HistoryTotals  `json:"month"`
	Days            []HistoryDay   `json:"days"`
	Open            int            `json:"open"`
	Urgent          int            `json:"urgent"`
	MedianFixHours  float64        `json:"median_fix_hours"`
	OpenedThisWeek  int            `json:"opened_this_week"`
	ResolvedAllTime int            `json:"resolved_all_time"`
	Events          []HistoryEvent `json:"events"`
	More            bool           `json:"more"`
	UTCOffset       int            `json:"utc_offset_minutes"` // décalage de l'heure du serveur, qui découpe les jours
}

// HistoryTotals compte les événements d'une période (failles pertinentes).
type HistoryTotals struct {
	New      int `json:"new"`
	Resolved int `json:"resolved"`
	Fixed    int `json:"fixed"`
	Gone     int `json:"gone"`
	Triaged  int `json:"triaged"`
	Urgent   int `json:"urgent"`
}

// HistoryDay résume une journée (heure locale du serveur).
type HistoryDay struct {
	Day         string `json:"day"` // AAAA-MM-JJ
	New         int    `json:"new"`
	NewSeverity string `json:"new_severity"`
	Resolved    int    `json:"resolved"`
	Triaged     int    `json:"triaged"`
	Open        int    `json:"open"` // -1 : inconnu
	Urgent      int    `json:"urgent"`
}

// HistoryEvent est une ligne du journal.
type HistoryEvent struct {
	At            string  `json:"at"`
	Kind          string  `json:"kind"`
	Label         string  `json:"label"`
	TargetID      string  `json:"target_id"`
	TargetName    string  `json:"target_name"`
	Project       string  `json:"project"`
	VulnID        string  `json:"vuln_id"`
	Package       string  `json:"package"`
	Version       string  `json:"version"`
	ToVersion     string  `json:"to_version"`
	Severity      string  `json:"severity"`
	Priority      int     `json:"priority"`
	PriorityLevel string  `json:"priority_level"`
	Relevance     string  `json:"relevance"`
	KEV           bool    `json:"kev"`
	OpenedAt      string  `json:"opened_at"`
	OpenHours     float64 `json:"open_hours"` // disparition : depuis combien de temps elle était là
	Status        string  `json:"status"`     // décision : statut choisi
	Note          string  `json:"note"`
	// Décision sur un geste entier (v0.14) : l'identifiant du geste et son titre ce jour-là ;
	// target_id et vuln_id sont alors vides.
	ActionID    string `json:"action_id,omitempty"`
	ActionTitle string `json:"action_title,omitempty"`
}

func rfc(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func totals(t store.HistoryTotals) HistoryTotals {
	return HistoryTotals{New: t.New, Resolved: t.Resolved, Fixed: t.Fixed, Gone: t.Gone, Triaged: t.Triaged, Urgent: t.Urgent}
}

// HistoryOf met l'historique au format de l'API.
func HistoryOf(st store.HistoryStats, evs []store.HistoryEvent, more bool) History {
	h := History{
		Since: rfc(st.Since), Today: totals(st.Today), Week: totals(st.Week), Month: totals(st.Month),
		Open: st.Open, Urgent: st.Urgent, MedianFixHours: st.MedianFixAge.Hours(), OpenedThisWeek: st.OpenedThisWeek,
		ResolvedAllTime: st.ResolvedAllTime, Days: []HistoryDay{}, Events: []HistoryEvent{}, More: more,
	}
	for _, d := range st.Days {
		h.Days = append(h.Days, HistoryDay{
			Day: d.Day.Format(time.DateOnly), New: d.New, NewSeverity: d.NewSeverity,
			Resolved: d.Resolved, Triaged: d.Triaged, Open: d.Open, Urgent: d.Urgent,
		})
	}
	for _, e := range evs {
		x := HistoryEvent{
			At: rfc(e.At), Kind: e.Kind, Label: e.Label(), TargetID: e.TargetID, TargetName: e.TargetName,
			Project: e.Project, VulnID: e.VulnID, Package: e.Package, Version: e.Version, ToVersion: e.ToVersion,
			Severity: e.Severity, Priority: e.Priority, Relevance: e.Relevance, KEV: e.KEV, OpenedAt: rfc(e.OpenedAt),
			OpenHours: e.Open().Hours(), Status: e.Status, Note: e.Note, ActionID: e.ActionID, ActionTitle: e.ActionTitle,
		}
		if e.Kind != store.EventTriage {
			x.PriorityLevel = store.PriorityLevel(e.Priority)
		}
		h.Events = append(h.Events, x)
	}
	return h
}

// history : GET /api/v1/history?kind=&period=&day=&noise=1&target=&offset=&limit=.
func (s *Server) history(ctx context.Context, w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	f := store.HistoryFilter{Kind: q.Get("kind"), Noise: q.Get("noise") == "1", TargetID: q.Get("target"), Limit: 100}
	switch f.Kind {
	case "", "resolved", store.EventNew, store.EventTriage:
	default:
		fail(w, http.StatusBadRequest, CodeInvalid, "genre inconnu (resolved, new, triage)")
		return
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			fail(w, http.StatusBadRequest, CodeInvalid, "limite invalide")
			return
		}
		f.Limit = min(n, 500)
	}
	f.Offset, _ = strconv.Atoi(q.Get("offset"))
	f.Offset = max(f.Offset, 0)
	nowT := time.Now()
	today := time.Date(nowT.Year(), nowT.Month(), nowT.Day(), 0, 0, 0, 0, time.Local)
	if d := q.Get("day"); d != "" {
		day, err := time.ParseInLocation(time.DateOnly, d, time.Local)
		if err != nil {
			fail(w, http.StatusBadRequest, CodeInvalid, "jour invalide (AAAA-MM-JJ)")
			return
		}
		f.Since, f.Until = day, day.AddDate(0, 0, 1)
	} else {
		switch p := q.Get("period"); p {
		case "", "7":
			f.Since = today.AddDate(0, 0, -6)
		case "1", "30":
			n, _ := strconv.Atoi(p)
			f.Since = today.AddDate(0, 0, -(n - 1))
		case "all":
		default:
			fail(w, http.StatusBadRequest, CodeInvalid, "période inconnue (1, 7, 30, all)")
			return
		}
	}
	st, err := s.Store.HistoryStats(ctx, store.ScopeOf(ctx), 30, time.Local)
	if err != nil {
		s.internal(w, err)
		return
	}
	evs, more, err := s.Store.History(ctx, store.ScopeOf(ctx), f)
	if err != nil {
		s.internal(w, err)
		return
	}
	h := HistoryOf(st, evs, more)
	_, off := nowT.Zone()
	h.UTCOffset = off / 60
	writeJSON(w, http.StatusOK, h)
}
