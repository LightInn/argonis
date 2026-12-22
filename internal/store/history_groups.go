package store

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/relevance"
)

// Le journal regroupé par cause (issue 49). Une analyse peut inscrire des milliers de lignes ; elles
// ont peu de causes : un noyau mis à jour, une image reconstruite, une dépendance montée partout, un
// avis qui paraît. Une entrée du journal est l'une d'elles :
//
//   - une cible, quand plusieurs de ses paquets ont changé à la même analyse (image reconstruite,
//     mise à jour du système) ;
//   - sinon un paquet et son changement de version, sur une cible ou plusieurs ; le noyau d'une
//     machine reste toujours à part ;
//   - une décision, avec toutes les cibles qu'elle couvre ;
//   - un événement qui n'est pas une faille (history_log.go).

// HistoryGroup est une entrée du journal.
type HistoryGroup struct {
	At   time.Time
	Kind string
	// Cause : voir HistoryEvent.Cause.
	Cause string
	// Une cible seule, ou plusieurs (Targets > 1 : TargetID est vide, TargetNames en nomme quelques-unes).
	TargetID, TargetName string
	TargetNames          []string
	Targets              int
	Node, Project        string
	// Un paquet seul, ou plusieurs (Packages > 1 : Package est vide).
	Package, Version, ToVersion string
	Packages                    int
	Kernel                      bool // le noyau d'une machine
	// VulnID : la seule faille de l'entrée, ou la plus grave.
	VulnID               string
	Count, Relevant, KEV int // constats, dont pertinents, dont exploités en vrai
	Severity             string
	Priority             int
	OpenedAt             time.Time // la plus ancienne apparition parmi eux
	Status, Note         string    // décision
	ActionID             string    // décision sur un geste, ou geste accompli
	// Événements hors des failles : ce qu'ils disent, où ils mènent, et leur identifiant.
	Title, Link, Ref string
}

// Label renvoie le libellé du genre d'événement.
func (g *HistoryGroup) Label() string { return EventLabel(g.Kind) }

// Resolves dit si l'entrée fait disparaître des failles.
func (g *HistoryGroup) Resolves() bool { return Resolves(g.Kind) }

// IsLog : l'entrée n'est pas faite de failles.
func (g *HistoryGroup) IsLog() bool {
	switch g.Kind {
	case EventActionDone, EventPROpened, EventPRMerged, EventIntrusion, EventIntrusionDecision, EventArgonis, EventScanFailed:
		return true
	}
	return false
}

// maxHistoryLines : lignes lues pour une période, déjà réunies par cible et paquet.
const maxHistoryLines = 20000

// fromTargetPackages : paquets changés sur une cible, à la même analyse, à partir desquels l'entrée
// est la cible plutôt que chaque paquet.
const fromTargetPackages = 3

// HistoryJournal rend les entrées du journal du périmètre sc, la plus récente d'abord ; f.Offset et
// f.Limit comptent des entrées.
func (s *Store) HistoryJournal(ctx context.Context, sc Scope, f HistoryFilter) ([]HistoryGroup, bool, error) {
	in, err := s.targetsIn(ctx, sc)
	if err != nil {
		return nil, false, err
	}
	if in != nil {
		f.only = idList(in)
	}
	limit := cmp.Or(max(f.Limit, 0), 100)
	lines, err := s.historyLines(ctx, f)
	if err != nil {
		return nil, false, err
	}
	out := groupLines(lines)
	decisions, err := s.decisionGroups(ctx, f)
	if err != nil {
		return nil, false, err
	}
	logs, err := s.logEntries(ctx, f, f.Offset+limit+1)
	if err != nil {
		return nil, false, err
	}
	out = append(append(out, decisions...), logs...)
	sortGroups(out)
	more := len(out) > f.Offset+limit || len(lines) == maxHistoryLines
	out = out[min(f.Offset, len(out)):]
	return out[:min(limit, len(out))], more, nil
}

func sortGroups(gs []HistoryGroup) {
	slices.SortStableFunc(gs, func(a, b HistoryGroup) int {
		return cmp.Or(b.At.Compare(a.At), cmp.Compare(b.KEV, a.KEV), cmp.Compare(b.Relevant, a.Relevant), cmp.Compare(b.Count, a.Count),
			cmp.Compare(a.TargetName, b.TargetName), cmp.Compare(a.Package, b.Package))
	})
}

// historyLine : les constats d'un même paquet d'une même cible, à la même analyse.
type historyLine struct {
	HistoryGroup

	at, eco string
}

// historyLines lit les failles apparues et disparues, réunies par cible et paquet.
func (s *Store) historyLines(ctx context.Context, f HistoryFilter) ([]historyLine, error) {
	kinds := historyKinds(f.Kind)
	if len(kinds) == 0 || f.Kind == KindOther {
		return nil, nil
	}
	where, args := f.eventsWhere(kinds)
	var out []historyLine
	// La faille montrée est la plus grave : MIN d'un rang de gravité suivi de l'identifiant.
	err := s.each(ctx, `SELECT at, kind, cause, target_id, MAX(target_name), MAX(project), ecosystem, package, version, to_version,
		SUM(MAX(count, 1)), SUM(CASE WHEN count > 0 THEN count_relevant ELSE relevance = 'relevant' END), SUM(kev), MAX(priority),
		MIN(CASE severity WHEN 'CRITICAL' THEN '0' WHEN 'HIGH' THEN '1' WHEN 'MEDIUM' THEN '2' WHEN 'LOW' THEN '3' ELSE '4' END || vuln_id),
		MIN(CASE WHEN opened_at <> '' THEN opened_at ELSE at END)
		FROM history_events WHERE `+where+`
		GROUP BY at, kind, cause, target_id, ecosystem, package, version, to_version ORDER BY at DESC LIMIT ?`, func(r *sql.Rows) error {
		var l historyLine
		var worst, opened string
		if err := r.Scan(&l.at, &l.Kind, &l.Cause, &l.TargetID, &l.TargetName, &l.Project, &l.eco, &l.Package, &l.Version, &l.ToVersion,
			&l.Count, &l.Relevant, &l.KEV, &l.Priority, &worst, &opened); err != nil {
			return err
		}
		l.At, l.OpenedAt = ParseTime(l.at), ParseTime(opened)
		l.Node, _, _ = strings.Cut(l.TargetID, "/")
		if rank := int(worst[0] - '0'); osv.Severities[rank] != osv.Unknown {
			l.Severity = osv.Severities[rank]
		}
		l.VulnID, l.Targets, l.Packages = worst[1:], 1, 1
		l.Kernel = l.Kind != EventGone && osEcosystem(l.eco) && isKernelSource(l.Package) && strings.HasSuffix(l.TargetID, "/"+KindHost)
		out = append(out, l)
		return nil
	}, append(args, maxHistoryLines)...)
	return out, err
}

type groupKey struct{ at, kind, cause, target, eco, pkg, version, to string }

// groupLines réunit les lignes par cible ou par paquet (voir en tête).
func groupLines(lines []historyLine) []HistoryGroup {
	perTarget := map[groupKey]int{}
	of := func(l *historyLine) groupKey {
		return groupKey{at: l.at, kind: l.Kind, cause: l.Cause, target: l.TargetID}
	}
	for i := range lines {
		if !lines[i].Kernel {
			perTarget[of(&lines[i])]++
		}
	}
	at := map[groupKey]int{}
	var out []HistoryGroup
	for i := range lines {
		l := &lines[i]
		k := of(l)
		if l.Kernel || l.Kind != EventGone && perTarget[k] < fromTargetPackages {
			k.eco, k.pkg, k.version, k.to = l.eco, l.Package, l.Version, l.ToVersion
			if !l.Kernel && l.Package != "" {
				k.target = ""
			}
		}
		if j, ok := at[k]; ok {
			out[j].merge(&l.HistoryGroup)
			continue
		}
		at[k] = len(out)
		l.TargetNames = []string{l.TargetName}
		out = append(out, l.HistoryGroup)
	}
	return out
}

// shownTargets : cibles nommées par une entrée qui en réunit plusieurs.
const shownTargets = 5

// merge ajoute à l'entrée une ligne de la même cause.
func (g *HistoryGroup) merge(l *HistoryGroup) {
	g.Count, g.Relevant, g.KEV = g.Count+l.Count, g.Relevant+l.Relevant, g.KEV+l.KEV
	g.Priority = max(g.Priority, l.Priority)
	if rankSeverity(l.Severity) < rankSeverity(g.Severity) {
		g.Severity, g.VulnID = l.Severity, l.VulnID
	}
	if l.OpenedAt.Before(g.OpenedAt) {
		g.OpenedAt = l.OpenedAt
	}
	if g.TargetID == l.TargetID && g.Targets == 1 { // autre paquet de la même cible
		g.Packages++
		g.Package, g.Version, g.ToVersion = "", "", ""
		return
	}
	g.Targets++
	g.TargetID = ""
	if len(g.TargetNames) < shownTargets && !slices.Contains(g.TargetNames, l.TargetName) {
		g.TargetNames = append(g.TargetNames, l.TargetName)
	}
	if g.Project != l.Project {
		g.Project = ""
	}
	if g.Node != l.Node {
		g.Node = ""
	}
}

func rankSeverity(sev string) int {
	if sev == "" {
		return len(osv.Severities)
	}
	return osv.SeverityRank(sev)
}

// decisionGroups : les décisions de suivi, une entrée par décision (celle d'un groupe écrit une
// ligne par cible).
func (s *Store) decisionGroups(ctx context.Context, f HistoryFilter) ([]HistoryGroup, error) {
	if f.Kind != "" && f.Kind != EventTriage || f.Severity != "" || f.KEV || f.Package != "" {
		return nil, nil
	}
	f.Kind, f.Offset, f.Limit = EventTriage, 0, maxHistoryLines
	evs, _, err := s.historyIn(ctx, f)
	if err != nil {
		return nil, err
	}
	type key struct {
		at                         time.Time
		vuln, action, status, note string
	}
	at := map[key]int{}
	var out []HistoryGroup
	for i := range evs {
		e := &evs[i]
		node, _, _ := strings.Cut(e.TargetID, "/")
		g := HistoryGroup{
			At: e.At, Kind: EventTriage, TargetID: e.TargetID, TargetName: e.TargetName, TargetNames: []string{e.TargetName}, Targets: 1, Node: node, Project: e.Project,
			VulnID: e.VulnID, Count: 1, Status: e.Status, Note: e.Note, ActionID: e.ActionID, Title: e.ActionTitle,
		}
		k := key{at: e.At, vuln: e.VulnID, action: e.ActionID, status: e.Status, note: e.Note}
		if j, ok := at[k]; ok {
			out[j].Packages = 1
			out[j].merge(&g)
			continue
		}
		at[k] = len(out)
		out = append(out, g)
	}
	return out, nil
}

// OldUrgent : les failles urgentes ouvertes depuis longtemps, sans décision qui les écarte.
type OldUrgent struct {
	Days     int // depuis plus de tant de jours
	Vulns    int // failles uniques
	Targets  int
	Oldest   time.Time
	Examples []string
}

// HistoryOldUrgent compte les failles urgentes encore ouvertes depuis plus de days jours.
func (s *Store) HistoryOldUrgent(ctx context.Context, sc Scope, days int) (OldUrgent, error) {
	o := OldUrgent{Days: days}
	in, err := s.targetsIn(ctx, sc)
	if err != nil {
		return o, err
	}
	q := statsScope{}
	if in != nil {
		q.only = idList(in)
	}
	nowT := time.Now().UTC()
	vulns, targets := map[string]bool{}, map[string]bool{}
	err = s.each(ctx, `SELECT target_id, vuln_id, opened_at FROM history_open h
		WHERE relevance = ? AND (kev = 1 OR priority >= 70) AND opened_at < ? AND NOT EXISTS (
			SELECT 1 FROM triage t WHERE t.target_id = h.target_id AND t.vuln_id = h.vuln_id
			AND (t.status IN (?, ?) OR t.status = ? AND t.until > ?))`+q.cond()+` ORDER BY opened_at, priority DESC, vuln_id`, func(r *sql.Rows) error {
		var target, vuln, opened string
		if err := r.Scan(&target, &vuln, &opened); err != nil {
			return err
		}
		if o.Oldest.IsZero() {
			o.Oldest = ParseTime(opened)
		}
		if !vulns[vuln] && len(o.Examples) < 3 {
			o.Examples = append(o.Examples, vuln)
		}
		vulns[vuln], targets[target] = true, true
		return nil
	}, q.args(relevance.Relevant, nowT.AddDate(0, 0, -days).Format(time.RFC3339), StatusAccepted, StatusFalsePositive, StatusPostponed, nowT.Format(time.RFC3339))...)
	o.Vulns, o.Targets = len(vulns), len(targets)
	return o, err
}

// HistoryPoint : le relevé d'un jour (constats pertinents ouverts) ; Relevant vaut -1 sans relevé.
type HistoryPoint struct {
	Day                            time.Time
	Relevant, Urgent, KEV, Fixable int
}

// HistoryCurve rend les relevés des derniers jours de la flotte, depuis le début du suivi. Le
// relevé quotidien compte toute la flotte : rien pour un dossier ou une étiquette.
func (s *Store) HistoryCurve(ctx context.Context, sc Scope, days int, loc *time.Location) ([]HistoryPoint, error) {
	if sc != WholeFleet {
		return nil, nil
	}
	nowT := time.Now().In(loc)
	today := time.Date(nowT.Year(), nowT.Month(), nowT.Day(), 0, 0, 0, 0, loc)
	from := today.AddDate(0, 0, -(days - 1))
	var out []HistoryPoint
	err := s.each(ctx, `SELECT day, relevant, urgent, kev, fixable FROM history_daily WHERE day >= ? ORDER BY day`, func(r *sql.Rows) error {
		var day string
		var p HistoryPoint
		if err := r.Scan(&day, &p.Relevant, &p.Urgent, &p.KEV, &p.Fixable); err != nil {
			return err
		}
		t, err := time.ParseInLocation(time.DateOnly, day, loc)
		if err != nil {
			return nil //nolint:nilerr // un jour illisible ne cache pas les autres
		}
		for n := len(out); n > 0 && out[n-1].Day.AddDate(0, 0, 1).Before(t); n = len(out) {
			out = append(out, HistoryPoint{Day: out[n-1].Day.AddDate(0, 0, 1), Relevant: -1, Urgent: -1, KEV: -1, Fixable: -1})
		}
		p.Day = t
		out = append(out, p)
		return nil
	}, from.Format(time.DateOnly))
	return out, err
}

// FixDelay : le délai médian de correction des failles d'une gravité.
type FixDelay struct {
	Severity string
	Median   time.Duration
	Count    int
}

// HistoryFixDelays rend, par gravité, le délai médian entre l'apparition d'une faille pertinente et
// sa correction (mise à jour ou paquet retiré ; ni cible retirée ni avis révisé) depuis since.
func (s *Store) HistoryFixDelays(ctx context.Context, sc Scope, since time.Time) ([]FixDelay, error) {
	in, err := s.targetsIn(ctx, sc)
	if err != nil {
		return nil, err
	}
	q := statsScope{}
	if in != nil {
		q.only = idList(in)
	}
	ages := map[string][]time.Duration{}
	if err := s.each(ctx, `SELECT severity, at, opened_at FROM history_events WHERE relevance = ? AND kind IN (?, ?) AND opened_at <> '' AND at >= ?`+q.cond(), func(r *sql.Rows) error {
		var sev, at, opened string
		if err := r.Scan(&sev, &at, &opened); err != nil {
			return err
		}
		ages[sev] = append(ages[sev], ParseTime(at).Sub(ParseTime(opened)))
		return nil
	}, q.args(relevance.Relevant, EventFixed, EventRemoved, since.UTC().Format(time.RFC3339))...); err != nil {
		return nil, err
	}
	var out []FixDelay
	for _, sev := range osv.Severities {
		if a := ages[sev]; len(a) > 0 {
			slices.Sort(a)
			out = append(out, FixDelay{Severity: sev, Median: a[len(a)/2], Count: len(a)})
		}
	}
	return out, nil
}

// EventSeen : la faille était là quand Argonis l'a vue, sans événement (premier passage, cible
// ajoutée). Seulement dans une frise.
const EventSeen = "seen"

// HistoryTimeline rend la frise d'une faille ou d'une cible (f.VulnID ou f.TargetID), bruit compris :
// les entrées du journal, et « vue le » pour ce qui est ouvert sans avoir été annoncé.
func (s *Store) HistoryTimeline(ctx context.Context, sc Scope, f HistoryFilter) ([]HistoryGroup, bool, error) {
	f.Noise, f.Since, f.Until = true, time.Time{}, time.Time{}
	out, more, err := s.HistoryJournal(ctx, sc, f)
	if err != nil {
		return nil, false, err
	}
	in, err := s.targetsIn(ctx, sc)
	if err != nil {
		return nil, false, err
	}
	q := statsScope{}
	if in != nil {
		q.only = idList(in)
	}
	col, id := "vuln_id", f.VulnID
	if f.TargetID != "" {
		col, id = "target_id", f.TargetID
	}
	at := map[time.Time]int{}
	err = s.each(ctx, `SELECT h.opened_at, h.target_id, MAX(h.target_name), COUNT(*), SUM(h.relevance = 'relevant'), SUM(h.kev), MIN(h.vuln_id) FROM history_open h
		WHERE h.`+col+` = ?`+q.cond()+` AND NOT EXISTS (SELECT 1 FROM history_events e WHERE e.at = h.opened_at AND e.target_id = h.target_id AND e.kind IN ('new', 'added', 'widened'))
		GROUP BY h.opened_at, h.target_id ORDER BY h.opened_at DESC LIMIT 200`, func(r *sql.Rows) error {
		var opened string
		g := HistoryGroup{Kind: EventSeen, Targets: 1, Packages: 1}
		if err := r.Scan(&opened, &g.TargetID, &g.TargetName, &g.Count, &g.Relevant, &g.KEV, &g.VulnID); err != nil {
			return err
		}
		g.At, g.OpenedAt, g.TargetNames = ParseTime(opened), ParseTime(opened), []string{g.TargetName}
		if j, ok := at[g.At]; ok {
			out[j].merge(&g)
			return nil
		}
		at[g.At] = len(out)
		out = append(out, g)
		return nil
	}, q.args(id)...)
	sortGroups(out)
	return out, more, err
}
