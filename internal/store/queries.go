package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/relevance"
)

const severityOrder = `CASE v.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END`

// Counts compte les failles distinctes par sévérité.
type Counts struct {
	Critical, High, Medium, Low, Unknown int
	Fixable                              int // failles ayant un correctif publié
}

// Total renvoie le nombre total de failles.
func (c Counts) Total() int { return c.Critical + c.High + c.Medium + c.Low + c.Unknown }

func (c *Counts) add(sev string, fixable bool, n int) {
	switch sev {
	case "CRITICAL":
		c.Critical += n
	case "HIGH":
		c.High += n
	case "MEDIUM":
		c.Medium += n
	case "LOW":
		c.Low += n
	default:
		c.Unknown += n
	}
	if fixable {
		c.Fixable += n
	}
}

// TargetSummary est une ligne du tableau des cibles.
type TargetSummary struct {
	Target
	Packages    int
	Counts      Counts
	Relevant    Counts // failles pertinentes seulement (voir internal/relevance)
	Noise       int    // failles probablement non atteignables ou non utilisées
	Origin      string // own (développé par vous) ou used (utilisé tel quel)
	SourceError string
	ScannedAt   time.Time
}

// Overview regroupe les chiffres de la page d'accueil.
type Overview struct {
	Counts         Counts // par couple (cible, faille)
	Relevant       Counts // idem, failles pertinentes seulement
	Noise          int    // failles probablement non atteignables ou non utilisées
	Targets        []TargetSummary
	Packages       int
	Urgent         int // constats de priorité urgente
	UrgentRelevant int // dont ceux jugés pertinents
	Exploited      int // constats dans le catalogue KEV
	Dismissed      int // constats écartés (faux positifs, risques acceptés, reports)
	Feeds          map[string]Feed
}

// presentFindings sélectionne les couples (cible, faille) distincts des cibles présentes.
const presentFindings = `
SELECT DISTINCT t.id AS tid, pv.vuln_id AS vid, v.severity AS sev, MAX(pv.fixed <> '') AS fixable
FROM targets t
JOIN packages p ON p.source = t.source
JOIN package_vulns pv ON pv.ecosystem = p.ecosystem AND pv.name = p.name AND pv.version = p.version
JOIN vulns v ON v.id = pv.vuln_id
WHERE t.present = 1 AND NOT ` + "EXISTS (SELECT 1 FROM triage tr WHERE tr.target_id = t.id AND tr.vuln_id = pv.vuln_id AND (tr.status IN ('accepted', 'false_positive') OR (tr.status = 'postponed' AND tr.until > strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))))" + `
GROUP BY t.id, pv.vuln_id`

// Overview calcule la vue d'ensemble.
func (s *Store) Overview(ctx context.Context) (Overview, error) {
	return cached(s, "overview", func() (Overview, error) { return s.overview(context.WithoutCancel(ctx)) })
}

func (s *Store) overview(ctx context.Context) (Overview, error) {
	var o Overview
	targets, err := s.targetSummaries(ctx, "")
	if err != nil {
		return o, err
	}
	o.Targets = targets
	for _, t := range targets {
		o.Packages += t.Packages
		o.Counts.Critical += t.Counts.Critical
		o.Counts.High += t.Counts.High
		o.Counts.Medium += t.Counts.Medium
		o.Counts.Low += t.Counts.Low
		o.Counts.Unknown += t.Counts.Unknown
		o.Counts.Fixable += t.Counts.Fixable
	}
	all, err := s.Findings(ctx, FindingFilter{Limit: 1 << 30, SkipImpact: true})
	if err != nil {
		return o, err
	}
	type vulnState struct {
		sev, level string
		fixable    bool
	}
	rel := map[string]map[string]*vulnState{} // cible → faille → état
	for _, f := range all {
		if f.Priority >= MinPriority(PriorityUrgent) {
			o.Urgent++
			if f.Relevance == relevance.Relevant {
				o.UrgentRelevant++
			}
		}
		if f.KEV {
			o.Exploited++
		}
		r := rel[f.TargetID]
		if r == nil {
			r = map[string]*vulnState{}
			rel[f.TargetID] = r
		}
		// Une faille présente sur plusieurs paquets d'une cible compte comme pertinente
		// dès qu'un seul de ces paquets l'est.
		st := r[f.VulnID]
		if st == nil {
			r[f.VulnID] = &vulnState{f.Severity, f.Relevance, f.Fixed != ""}
			continue
		}
		st.fixable = st.fixable || f.Fixed != ""
		if relevance.Rank(f.Relevance) < relevance.Rank(st.level) {
			st.level = f.Relevance
		}
	}
	for i := range o.Targets {
		t := &o.Targets[i]
		r := rel[t.ID]
		if r == nil {
			continue
		}
		for _, st := range r {
			if relevance.Noise(st.level) {
				t.Noise++
				continue
			}
			t.Relevant.add(st.sev, st.fixable, 1)
		}
		o.Noise += t.Noise
		o.Relevant.Critical += t.Relevant.Critical
		o.Relevant.High += t.Relevant.High
		o.Relevant.Medium += t.Relevant.Medium
		o.Relevant.Low += t.Relevant.Low
		o.Relevant.Unknown += t.Relevant.Unknown
		o.Relevant.Fixable += t.Relevant.Fixable
	}
	dismissed, err := s.Findings(ctx, FindingFilter{Dismissed: true, Limit: 1 << 30, SkipImpact: true})
	if err != nil {
		return o, err
	}
	o.Dismissed = len(dismissed)
	o.Feeds, err = s.Feeds(ctx)
	return o, err
}

// TargetSummary renvoie une cible et ses compteurs.
func (s *Store) TargetSummary(ctx context.Context, id string) (TargetSummary, error) {
	ts, err := s.targetSummaries(ctx, id)
	if err != nil {
		return TargetSummary{}, err
	}
	if len(ts) == 0 {
		return TargetSummary{}, sql.ErrNoRows
	}
	return ts[0], nil
}

func (s *Store) targetSummaries(ctx context.Context, id string) ([]TargetSummary, error) {
	q := `
SELECT t.id, t.node, t.kind, t.name, t.image, t.source, t.state, t.public_ports, t.coolify_uuid, t.coolify_name,
	t.coolify_kind, t.coolify_project, t.coolify_fqdn, t.coolify_git, t.platform, t.own, t.present, t.last_seen,
	COALESCE(src.error, ''), COALESCE(src.scanned_at, ''),
	(SELECT COUNT(*) FROM (SELECT DISTINCT ecosystem, name, version FROM packages WHERE source = t.source))
FROM targets t LEFT JOIN sources src ON src.id = t.source
WHERE (t.present = 1 OR t.id = ?) AND (? = '' OR t.id = ?)
ORDER BY t.node, t.kind = 'container', t.platform, t.coolify_project = '', t.coolify_project, t.name`
	rows, err := s.db.QueryContext(ctx, q, id, id, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TargetSummary
	idx := map[string]int{}
	for rows.Next() {
		var ts TargetSummary
		var ports, seen, scanned string
		if err := rows.Scan(&ts.ID, &ts.Node, &ts.Kind, &ts.Name, &ts.Image, &ts.Source, &ts.State, &ports, &ts.CoolifyUUID,
			&ts.CoolifyName, &ts.CoolifyKind, &ts.CoolifyProject, &ts.CoolifyFQDN, &ts.CoolifyGit, &ts.Platform, &ts.Own,
			&ts.Present, &seen, &ts.SourceError, &scanned, &ts.Packages); err != nil {
			return nil, err
		}
		ts.PublicPorts = splitNonEmpty(ports, ",")
		ts.LastSeen, ts.ScannedAt = ParseTime(seen), ParseTime(scanned)
		idx[ts.ID] = len(out)
		out = append(out, ts)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()

	overrides, err := s.originOverrides(ctx)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Origin = originOf(overrides[out[i].ID], out[i].Kind, out[i].CoolifyGit, out[i].Own)
	}

	crow, err := s.db.QueryContext(ctx, `SELECT tid, sev, fixable, COUNT(*) FROM (`+presentFindings+`) GROUP BY tid, sev, fixable`)
	if err != nil {
		return nil, err
	}
	defer crow.Close()
	for crow.Next() {
		var tid, sev string
		var fixable bool
		var n int
		if err := crow.Scan(&tid, &sev, &fixable, &n); err != nil {
			return nil, err
		}
		if i, ok := idx[tid]; ok {
			out[i].Counts.add(sev, fixable, n)
		}
	}
	return out, crow.Err()
}

// Finding est une faille sur un paquet d'une cible.
type Finding struct {
	TargetID       string
	Node           string
	TargetName     string
	CoolifyName    string
	CoolifyProject string
	Ecosystem      string
	Package        string
	Version        string
	Locations      []string
	VulnID         string
	CVEs           []string
	Summary        string
	Severity       string
	Score          float64
	Fixed          string
	FirstSeen      time.Time
	KEV            bool    // dans le catalogue des failles exploitées (CISA)
	Ransomware     bool    // exploitée par des rançongiciels
	EPSS           float64 // probabilité d'exploitation à 30 jours, 0 si inconnue
	Exposed        bool    // cible joignable de l'extérieur
	Priority       int     // 0 à 100
	Criticality    string  // criticité manuelle de la cible
	Status         string  // suivi : open, in_progress, postponed, accepted, false_positive
	Note           string  // justification du statut
	Until          time.Time

	EPSSKnown bool               // un score EPSS existe (0 sinon : inconnu)
	Published time.Time          // date de publication de la faille
	Origin    string             // own ou used (voir origin.go)
	Relevance string             // pertinente, probablement non atteignable ou non utilisée (voir internal/relevance)
	Reasons   []relevance.Reason // pourquoi
	Impact    string             // catégorie d'impact : RCE, TAKEOVER, CLIENT, DB, LEAK, CORRUPTION, BLACKOUT, VULN (voir internal/impact)
}

// RelevanceLabel renvoie le libellé du niveau de pertinence.
func (f Finding) RelevanceLabel() string { return relevance.Label(f.Relevance) }

// Noisy indique un constat que la pertinence range hors de la liste par défaut.
func (f Finding) Noisy() bool { return relevance.Noise(f.Relevance) }

// StatusLabel renvoie le libellé du statut de suivi.
func (f Finding) StatusLabel() string { return StatusLabel(f.Status) }

// Dismissed indique un constat écarté de la liste par défaut.
func (f Finding) Dismissed() bool {
	return f.Status == StatusAccepted || f.Status == StatusFalsePositive || (f.Status == StatusPostponed && f.Until.After(time.Now()))
}

// Level renvoie le niveau de priorité du constat.
func (f Finding) Level() string { return PriorityLevel(f.Priority) }

// FindingFilter restreint la liste des constats.
type FindingFilter struct {
	TargetID    string
	VulnID      string
	Severity    string
	Query       string // recherche libre : identifiant, CVE, paquet, résumé
	FixableOnly bool
	KEVOnly     bool
	Priority    string // niveau minimal : urgent, haute, moyenne
	Dismissed   bool   // constats écartés seulement (faux positifs, risques acceptés, reports)
	All         bool   // écartés compris
	// Relevance restreint par pertinence : "" (tous), "relevant", "noise" (non atteignables
	// ou non utilisés), "unlikely" ou "unused".
	Relevance string
	Since     time.Time // constats apparus après cette date (zéro : tous)
	Limit     int
	// SkipImpact ne classe pas l'impact (Finding.Impact reste vide) : pour les totaux, qui n'en ont pas besoin.
	SkipImpact bool
}

// Findings liste les constats, les plus graves d'abord.
func (s *Store) Findings(ctx context.Context, f FindingFilter) ([]Finding, error) {
	fs, err := cached(s, fmt.Sprintf("findings:%+v", f), func() ([]Finding, error) { return s.findings(context.WithoutCancel(ctx), f) })
	if s.cache != nil {
		fs = cloneSlice(fs) // l'appelant peut trier ou tronquer sa copie
	}
	return fs, err
}

func (s *Store) findings(ctx context.Context, f FindingFilter) ([]Finding, error) {
	var where []string
	var args []any
	where = append(where, "t.present = 1")
	if f.TargetID != "" {
		where = append(where, "t.id = ?")
		args = append(args, f.TargetID)
	}
	if f.VulnID != "" {
		where = append(where, "v.id = ?")
		args = append(args, f.VulnID)
	}
	if f.Severity != "" {
		where = append(where, "v.severity = ?")
		args = append(args, f.Severity)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q) + "%"
		where = append(where, `(v.id LIKE ? ESCAPE '\' OR v.cves LIKE ? ESCAPE '\' OR p.name LIKE ? ESCAPE '\' OR v.summary LIKE ? ESCAPE '\')`)
		args = append(args, like, like, like, like)
	}
	if f.FixableOnly {
		where = append(where, "pv.fixed <> ''")
	}
	if f.KEVOnly {
		where = append(where, "EXISTS (SELECT 1 FROM vuln_cves vc JOIN kev k ON k.cve = vc.cve WHERE vc.vuln_id = v.id)")
	}
	switch {
	case f.Dismissed:
		where = append(where, hiddenTriage("v.id"))
	case !f.All:
		where = append(where, "NOT "+hiddenTriage("v.id"))
	}
	outer := ""
	if m := MinPriority(f.Priority); m > 0 {
		outer = fmt.Sprintf("WHERE priority >= %d", m)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 500
	}
	q := `
SELECT * FROM (
SELECT *, ` + priorityExpr + ` AS priority FROM (
SELECT t.id AS tid, t.node, t.name AS tname, t.coolify_name, t.coolify_project, p.ecosystem, p.name AS pname, p.version,
	GROUP_CONCAT(DISTINCT p.location) AS locs, v.id AS vid, v.cves, v.summary, v.severity AS severity, v.score AS score,
	pv.fixed, pv.first_seen AS first_seen,
	(SELECT MAX(k.ransomware) FROM vuln_cves vc JOIN kev k ON k.cve = vc.cve WHERE vc.vuln_id = v.id) AS kev,
	(SELECT MAX(e.score) FROM vuln_cves vc JOIN epss e ON e.cve = vc.cve WHERE vc.vuln_id = v.id) AS epss,
	t.exposed AS exposed,
	COALESCE((SELECT ts.criticality FROM target_settings ts WHERE ts.target_id = t.id), 'normale') AS criticality,
	COALESCE((SELECT tr.status FROM triage tr WHERE tr.target_id = t.id AND tr.vuln_id = v.id), 'open') AS tstatus,
	COALESCE((SELECT tr.note FROM triage tr WHERE tr.target_id = t.id AND tr.vuln_id = v.id), '') AS tnote,
	COALESCE((SELECT tr.until FROM triage tr WHERE tr.target_id = t.id AND tr.vuln_id = v.id), '') AS tuntil,
	t.kind AS tkind, substr(v.details, 1, 4000) AS details, v.published AS published, v.av AS av, v.imports AS imports,
	MIN(p.dev) AS dev, MAX(p.layer_cmd) AS layer_cmd, MIN(p.reach) AS reach, GROUP_CONCAT(p.linked, char(10)) AS linked,
	(SELECT COUNT(*) FROM epss e JOIN vuln_cves vc ON vc.cve = e.cve WHERE vc.vuln_id = v.id) AS epss_rows,
	COALESCE((SELECT ts.origin FROM target_settings ts WHERE ts.target_id = t.id), '') AS torigin, t.coolify_git AS tgit, t.own AS town
FROM targets t
JOIN packages p ON p.source = t.source
JOIN package_vulns pv ON pv.ecosystem = p.ecosystem AND pv.name = p.name AND pv.version = p.version
JOIN vulns v ON v.id = pv.vuln_id
WHERE ` + strings.Join(where, " AND ") + `
GROUP BY t.id, p.ecosystem, p.name, p.version, v.id
)) ` + outer + `
ORDER BY priority DESC, score DESC, first_seen DESC, tname, pname`
	want, since := f.Relevance, f.Since
	skipImpact := f.SkipImpact
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Finding
	for rows.Next() {
		var f Finding
		var locs sql.NullString
		var cves, first string
		var until, tkind, details, published, av, imports, layerCmd, linked, torigin, tgit string
		var dev, reach, epssRows, town int
		var kev sql.NullInt64
		var epss sql.NullFloat64
		if err := rows.Scan(&f.TargetID, &f.Node, &f.TargetName, &f.CoolifyName, &f.CoolifyProject, &f.Ecosystem, &f.Package,
			&f.Version, &locs, &f.VulnID, &cves, &f.Summary, &f.Severity, &f.Score, &f.Fixed, &first,
			&kev, &epss, &f.Exposed, &f.Criticality, &f.Status, &f.Note, &until, &tkind, &details, &published, &av, &imports, &dev, &layerCmd, &reach, &linked,
			&epssRows, &torigin, &tgit, &town, &f.Priority); err != nil {
			return nil, err
		}
		f.EPSSKnown = epssRows > 0 && epss.Valid
		f.Published = ParseTime(published)
		f.Until = ParseTime(until)
		f.KEV, f.Ransomware, f.EPSS = kev.Valid, kev.Int64 > 0, epss.Float64
		for _, l := range splitNonEmpty(locs.String, ",") {
			if l != "" {
				f.Locations = append(f.Locations, l)
			}
		}
		f.CVEs = splitNonEmpty(cves, ",")
		f.Origin = originOf(torigin, tkind, tgit, town == 1)
		f.FirstSeen = ParseTime(first)
		op := derived.otherPlatform(f.VulnID, f.Summary, details)
		res := relevance.Assess(relevance.Input{
			OtherPlatform: op,
			Ecosystem:     f.Ecosystem, Package: f.Package, Version: f.Version, Locations: f.Locations,
			Container: tkind == "container", ThirdParty: f.Origin == OriginUsed, Exposed: f.Exposed, KEV: f.KEV, EPSS: f.EPSS, EPSSKnown: f.EPSSKnown,
			Published: f.Published, Summary: f.Summary, Details: details, Vuln: decodeFeatures(av, imports),
			Facts: relevance.PkgFacts{DevOnly: dev == 1, LayerCmd: layerCmd, Reach: reach == 1, Linked: splitLines(linked)},
		})
		f.Relevance, f.Reasons = res.Level, res.Reasons
		if !f.matches(want) || (!since.IsZero() && f.FirstSeen.Before(since)) {
			continue
		}
		if !skipImpact {
			f.Impact = derived.tag(f.VulnID, f.Summary, details).Code
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Les constats pertinents d'abord ; à pertinence égale l'ordre de priorité de la requête est conservé.
	slices.SortStableFunc(out, func(a, b Finding) int { return relevance.Rank(a.Relevance) - relevance.Rank(b.Relevance) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// matches applique le filtre de pertinence ("" : tout).
func (f Finding) matches(want string) bool {
	switch want {
	case "":
		return true
	case "noise":
		return relevance.Noise(f.Relevance)
	}
	return f.Relevance == want
}
