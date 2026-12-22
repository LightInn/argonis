package remote

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/osv"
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
	Groups          []HistoryGroup `json:"groups,omitempty"` // v0.22, avec group=1 : le journal réuni par cause, à la place d'events
	More            bool           `json:"more"`
	UTCOffset       int            `json:"utc_offset_minutes"` // décalage de l'heure du serveur, qui découpe les jours
	// Units (v0.22) : ce que compte chaque nombre (voir units.go).
	Units map[string]string `json:"units"`
}

// HistoryTotals compte les événements d'une période (failles pertinentes).
type HistoryTotals struct {
	New      int `json:"new"`
	Resolved int `json:"resolved"`
	Fixed    int `json:"fixed"`
	Gone     int `json:"gone"`
	Triaged  int `json:"triaged"`
	Urgent   int `json:"urgent"`
	// Added, Known (v0.22) : cibles ajoutées ou de retour, et failles venues avec elles ou qu'une
	// nouvelle version d'Argonis reconnaît ; ni les unes ni les autres ne sont dans New.
	Added int `json:"targets_added"`
	Known int `json:"known"`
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
	Added       int    `json:"targets_added"` // v0.22, comme HistoryTotals
	Known       int    `json:"known"`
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
	// Cause (v0.22) : ce qui explique une nouvelle (advisory, package) ou une cible ajoutée (back).
	Cause      string `json:"cause,omitempty"`
	CauseLabel string `json:"cause_label,omitempty"`
	// Count, CountRelevant (v0.22) : les failles que compte un événement added ou widened.
	Count         int `json:"count,omitempty"`
	CountRelevant int `json:"count_relevant,omitempty"`
}

// HistoryGroup est une entrée du journal réuni par cause (v0.22) : un noyau mis à jour, une image
// reconstruite, une dépendance montée partout, une décision, ou ce qui n'est pas une faille.
type HistoryGroup struct {
	At        string   `json:"at"`
	Kind      string   `json:"kind"`
	Label     string   `json:"label"`
	Cause     string   `json:"cause,omitempty"`
	TargetID  string   `json:"target_id,omitempty"` // vide quand l'entrée réunit plusieurs cibles
	Targets   int      `json:"targets,omitempty"`
	Names     []string `json:"target_names,omitempty"` // les cinq premières
	Node      string   `json:"node,omitempty"`
	Project   string   `json:"project,omitempty"`
	Package   string   `json:"package,omitempty"` // vide quand l'entrée réunit plusieurs paquets
	Packages  int      `json:"packages,omitempty"`
	Version   string   `json:"version,omitempty"`
	ToVersion string   `json:"to_version,omitempty"`
	VulnID    string   `json:"vuln_id,omitempty"` // la plus grave
	Severity  string   `json:"severity,omitempty"`
	Count     int      `json:"count"`
	Relevant  int      `json:"count_relevant"`
	KEV       int      `json:"count_kev"`
	OpenedAt  string   `json:"opened_at,omitempty"`
	Status    string   `json:"status,omitempty"`
	Note      string   `json:"note,omitempty"`
	ActionID  string   `json:"action_id,omitempty"`
	Title     string   `json:"title,omitempty"`
	URL       string   `json:"url,omitempty"`
}

func groupOf(g *store.HistoryGroup) HistoryGroup {
	return HistoryGroup{
		At: rfc(g.At), Kind: g.Kind, Label: g.Label(), Cause: g.Cause, TargetID: g.TargetID, Targets: g.Targets, Names: g.TargetNames, Node: g.Node, Project: g.Project,
		Package: g.Package, Packages: g.Packages, Version: g.Version, ToVersion: g.ToVersion, VulnID: g.VulnID, Severity: g.Severity, Count: g.Count, Relevant: g.Relevant,
		KEV: g.KEV, OpenedAt: rfc(g.OpenedAt), Status: g.Status, Note: g.Note, ActionID: g.ActionID, Title: g.Title, URL: g.Link,
	}
}

func rfc(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func totals(t store.HistoryTotals) HistoryTotals {
	return HistoryTotals{New: t.New, Resolved: t.Resolved, Fixed: t.Fixed, Gone: t.Gone, Triaged: t.Triaged, Urgent: t.Urgent, Added: t.Added, Known: t.Known}
}

// HistoryOf met l'historique au format de l'API.
func HistoryOf(st store.HistoryStats, evs []store.HistoryEvent, more bool) History {
	h := History{
		Since: rfc(st.Since), Today: totals(st.Today), Week: totals(st.Week), Month: totals(st.Month),
		Open: st.Open, Urgent: st.Urgent, MedianFixHours: st.MedianFixAge.Hours(), OpenedThisWeek: st.OpenedThisWeek,
		ResolvedAllTime: st.ResolvedAllTime, Days: []HistoryDay{}, Events: []HistoryEvent{}, More: more, Units: historyUnits,
	}
	for _, d := range st.Days {
		h.Days = append(h.Days, HistoryDay{
			Day: d.Day.Format(time.DateOnly), New: d.New, NewSeverity: d.NewSeverity,
			Resolved: d.Resolved, Triaged: d.Triaged, Open: d.Open, Urgent: d.Urgent, Added: d.Added, Known: d.Known,
		})
	}
	for _, e := range evs {
		x := HistoryEvent{
			At: rfc(e.At), Kind: e.Kind, Label: e.Label(), TargetID: e.TargetID, TargetName: e.TargetName,
			Project: e.Project, VulnID: e.VulnID, Package: e.Package, Version: e.Version, ToVersion: e.ToVersion,
			Severity: e.Severity, Priority: e.Priority, Relevance: e.Relevance, KEV: e.KEV, OpenedAt: rfc(e.OpenedAt),
			OpenHours: e.Open().Hours(), Status: e.Status, Note: e.Note, ActionID: e.ActionID, ActionTitle: e.ActionTitle,
			Cause: e.Cause, CauseLabel: store.CauseLabel(e.Cause), Count: e.Count, CountRelevant: e.CountRelevant,
		}
		if e.Kind != store.EventTriage {
			x.PriorityLevel = store.PriorityLevel(e.Priority)
		}
		h.Events = append(h.Events, x)
	}
	return h
}

// historyFilter lit les filtres de l'historique ; msg dit ce qui n'est pas accepté ("" : rien).
func historyFilter(q url.Values, now time.Time) (f store.HistoryFilter, msg string) {
	f = store.HistoryFilter{
		Kind: q.Get("kind"), Noise: q.Get("noise") == "1", TargetID: q.Get("target"), Limit: 100,
		VulnID: q.Get("vuln"), Query: strings.TrimSpace(q.Get("q")), Severity: strings.ToUpper(q.Get("severity")), KEV: q.Get("kev") == "1",
		Node: q.Get("node"), Project: q.Get("project"), Package: q.Get("package"),
	}
	if !store.HistoryKind(f.Kind) {
		return f, "genre inconnu (resolved, new, triage, other)"
	}
	if f.Severity != "" && !slices.Contains(osv.Severities, f.Severity) {
		return f, "gravité inconnue (" + strings.ToLower(strings.Join(osv.Severities, ", ")) + ")"
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return f, "limite invalide"
		}
		f.Limit = min(n, 500)
	}
	f.Offset, _ = strconv.Atoi(q.Get("offset"))
	f.Offset = max(f.Offset, 0)
	if d := q.Get("day"); d != "" {
		day, err := time.ParseInLocation(time.DateOnly, d, time.Local)
		if err != nil {
			return f, "jour invalide (AAAA-MM-JJ)"
		}
		f.Since, f.Until = day, day.AddDate(0, 0, 1)
		return f, ""
	}
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local)
	switch p := cmp.Or(q.Get("period"), "7"); p {
	case "1", "7", "30", "90":
		n, _ := strconv.Atoi(p)
		f.Since = today.AddDate(0, 0, -(n - 1))
	case "all":
	default:
		return f, "période inconnue (1, 7, 30, 90, all)"
	}
	return f, ""
}

// history : GET /api/v1/history?kind=&period=&day=&noise=1&target=&vuln=&q=&severity=&kev=1&node=&project=&package=&group=1&offset=&limit=.
func (s *Server) history(ctx context.Context, w http.ResponseWriter, r *http.Request, _ string) {
	q, nowT := r.URL.Query(), time.Now()
	f, msg := historyFilter(q, nowT)
	if msg != "" {
		fail(w, http.StatusBadRequest, CodeInvalid, msg)
		return
	}
	sc := store.ScopeOf(ctx)
	st, err := s.Store.HistoryStats(ctx, sc, 30, time.Local)
	if err != nil {
		s.internal(w, err)
		return
	}
	var h History
	if q.Get("group") == "1" {
		groups, more, err := s.Store.HistoryJournal(ctx, sc, f)
		if err != nil {
			s.internal(w, err)
			return
		}
		h = HistoryOf(st, nil, more)
		for i := range groups {
			h.Groups = append(h.Groups, groupOf(&groups[i]))
		}
	} else {
		evs, more, err := s.Store.History(ctx, sc, f)
		if err != nil {
			s.internal(w, err)
			return
		}
		h = HistoryOf(st, evs, more)
	}
	_, off := nowT.Zone()
	h.UTCOffset = off / 60
	writeJSON(w, http.StatusOK, h)
}
