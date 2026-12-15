package remote

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/impact"
	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/store"
)

// Counts compte les failles par sévérité.
type Counts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
	Fixable  int `json:"fixable"`
}

func countsOf(c store.Counts) Counts {
	return Counts{c.Critical, c.High, c.Medium, c.Low, c.Unknown, c.Fixable}
}

// Scan résume la dernière analyse.
type Scan struct {
	Kind       string    `json:"kind"`
	Status     string    `json:"status"`
	FinishedAt time.Time `json:"finished_at"`
	Message    string    `json:"message"`
}

// Node résume une machine.
type Node struct {
	Name     string    `json:"name"`
	Role     string    `json:"role"`
	LastSeen time.Time `json:"last_seen"`
	Silent   bool      `json:"silent"`
	Revoked  bool      `json:"revoked"`
	Version  string    `json:"version"`
	Targets  int       `json:"targets"`
}

// Coolify décrit la ressource Coolify d'une cible.
type Coolify struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Project string `json:"project"`
	FQDN    string `json:"fqdn"`
	Git     string `json:"git"`
}

// Target résume une cible.
type Target struct {
	ID          string   `json:"id"`
	Node        string   `json:"node"`
	Kind        string   `json:"kind"`
	Name        string   `json:"name"`
	Image       string   `json:"image"`
	State       string   `json:"state"`
	PublicPorts []string `json:"public_ports"`
	Packages    int      `json:"packages"`
	Counts      Counts   `json:"counts"`
	Relevant    Counts   `json:"relevant"` // failles pertinentes seulement
	Noise       int      `json:"noise"`    // masquées : probablement non atteignables ou non utilisées
	Coolify     *Coolify `json:"coolify,omitempty"`
}

// Summary est la vue d'ensemble.
type Summary struct {
	Instance    string    `json:"instance"`
	Version     string    `json:"version"`
	GeneratedAt time.Time `json:"generated_at"`
	Counts      Counts    `json:"counts"`
	Relevant    Counts    `json:"relevant"` // idem, failles pertinentes seulement (voir relevance dans les constats)
	Noise       int       `json:"noise"`    // failles masquées : probablement non atteignables ou non utilisées
	UrgentRel   int       `json:"urgent_relevant"`
	Urgent      int       `json:"urgent"`    // constats de priorité urgente
	Exploited   int       `json:"exploited"` // constats dans le catalogue KEV
	Dismissed   int       `json:"dismissed"` // constats écartés
	LastScan    *Scan     `json:"last_scan,omitempty"`
	Nodes       []Node    `json:"nodes"`
	Targets     []Target  `json:"targets"`
	New24h      int       `json:"new_24h"`   // failles pertinentes distinctes apparues depuis 24 h
	New7d       int       `json:"new_7d"`    // ... depuis 7 jours
	TopRisks    []Risk    `json:"top_risks"` // cibles les plus menacées, de la pire à la moins grave
}

// Risk résume les failles pertinentes d'une cible.
type Risk struct {
	TargetID    string `json:"target_id"`
	Name        string `json:"name"`
	Project     string `json:"project,omitempty"`
	Node        string `json:"node"`
	Urgent      int    `json:"urgent"`
	KEV         int    `json:"kev"`
	Total       int    `json:"relevant"`
	MaxPriority int    `json:"max_priority"`
	Exposed     bool   `json:"exposed"`
}

// Finding est une faille sur un paquet d'une cible.
type Finding struct {
	TargetID       string     `json:"target_id"`
	Node           string     `json:"node"`
	TargetName     string     `json:"target_name"`
	CoolifyName    string     `json:"coolify_name,omitempty"`
	CoolifyProject string     `json:"coolify_project,omitempty"`
	Ecosystem      string     `json:"ecosystem"`
	Package        string     `json:"package"`
	Version        string     `json:"version"`
	VulnID         string     `json:"vuln_id"`
	CVEs           []string   `json:"cves"`
	Summary        string     `json:"summary"`
	Severity       string     `json:"severity"`
	Score          float64    `json:"score"`
	Fixed          string     `json:"fixed"`
	FirstSeen      time.Time  `json:"first_seen"`
	Priority       int        `json:"priority"`       // 0 à 100
	Level          string     `json:"priority_level"` // urgent, haute, moyenne, basse
	KEV            bool       `json:"kev"`
	Ransomware     bool       `json:"ransomware"`
	EPSS           float64    `json:"epss"`
	Exposed        bool       `json:"exposed"`
	Status         string     `json:"status"`                // open, in_progress, postponed, accepted, false_positive
	StatusNote     string     `json:"status_note,omitempty"` // justification
	Until          *time.Time `json:"postponed_until,omitempty"`
	Criticality    string     `json:"criticality"` // critique, normale, faible

	// Pertinence : la faille est-elle réellement atteignable ici ? (voir docs/api.md)
	Relevance string   `json:"relevance"`         // relevant, unlikely, unused
	Reasons   []Reason `json:"relevance_reasons"` // pourquoi, avec la base de chaque raison
	// Impact : RCE, TAKEOVER, CLIENT, DB, LEAK, CORRUPTION, BLACKOUT ou VULN (voir docs/api.md).
	Impact string `json:"impact"`
	// AlertStatus : alerte (pas de CVE), ouverte (CVE sans correctif) ou patchée (correctif publié).
	AlertStatus string `json:"alert_status"`
}

// Reason explique un niveau de pertinence. Basis vaut detected (fait observé) ou assumed (hypothèse).
type Reason struct {
	Code  string `json:"code"`
	Text  string `json:"text"`
	Basis string `json:"basis"`
}

// Vuln est la fiche d'une faille.
type Vuln struct {
	ID         string    `json:"id"`
	Summary    string    `json:"summary"`
	Details    string    `json:"details"`
	Severity   string    `json:"severity"`
	Score      float64   `json:"score"`
	CVEs       []string  `json:"cves"`
	Published  time.Time `json:"published"`
	Modified   time.Time `json:"modified"`
	References []string  `json:"references"`
	Findings   []Finding `json:"findings"`
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func (s *Server) summary(ctx context.Context, w http.ResponseWriter, _ *http.Request, _ string) {
	out, err := BuildSummary(ctx, s.Store, s.Instance, s.Version)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// BuildSummary construit la synthèse, partagée par l'API desktop et le serveur MCP.
func BuildSummary(ctx context.Context, st *store.Store, instance, version string) (Summary, error) {
	ov, err := st.Overview(ctx)
	if err != nil {
		return Summary{}, err
	}
	nodes, err := st.Nodes(ctx)
	if err != nil {
		return Summary{}, err
	}
	scans, err := st.Scans(ctx, 5)
	if err != nil {
		return Summary{}, err
	}
	now := time.Now()
	out := Summary{Instance: instance, Version: version, GeneratedAt: now.UTC(), Counts: countsOf(ov.Counts),
		Relevant: countsOf(ov.Relevant), Noise: ov.Noise, UrgentRel: ov.UrgentRelevant, Urgent: ov.Urgent, Exploited: ov.Exploited, Dismissed: ov.Dismissed, Nodes: []Node{}, Targets: []Target{}}
	for _, sc := range scans {
		if sc.Status != "running" {
			out.LastScan = &Scan{Kind: sc.Kind, Status: sc.Status, FinishedAt: sc.FinishedAt.UTC(), Message: sc.Message}
			break
		}
	}
	for _, n := range nodes {
		out.Nodes = append(out.Nodes, Node{Name: n.Name, Role: n.Role, LastSeen: n.LastSeen.UTC(), Silent: n.Silent(now),
			Revoked: n.Revoked, Version: n.Version, Targets: n.Targets})
	}
	for _, t := range ov.Targets {
		tt := Target{ID: t.ID, Node: t.Node, Kind: t.Kind, Name: t.Name, Image: t.Image, State: t.State,
			PublicPorts: nonNil(t.PublicPorts), Packages: t.Packages, Counts: countsOf(t.Counts),
			Relevant: countsOf(t.Relevant), Noise: t.Noise}
		if t.CoolifyUUID != "" {
			tt.Coolify = &Coolify{Name: t.CoolifyName, Kind: t.CoolifyKind, Project: t.CoolifyProject, FQDN: t.CoolifyFQDN, Git: t.CoolifyGit}
		}
		out.Targets = append(out.Targets, tt)
	}
	fs, err := st.Findings(ctx, store.FindingFilter{Relevance: relevance.Relevant, Limit: 5000})
	if err != nil {
		return Summary{}, err
	}
	out.New24h = len(distinct(store.NewSince(fs, now.Add(-24*time.Hour))))
	out.New7d = len(distinct(store.NewSince(fs, now.Add(-7*24*time.Hour))))
	out.TopRisks = []Risk{}
	for _, r := range store.RiskRanking(fs) {
		if len(out.TopRisks) == 5 {
			break
		}
		out.TopRisks = append(out.TopRisks, Risk{TargetID: r.ID, Name: r.Name, Project: r.Project, Node: r.Node, Urgent: r.Urgent,
			KEV: r.KEV, Total: r.Total, MaxPriority: r.Max, Exposed: r.Exposed})
	}
	return out, nil
}

func distinct(fs []store.Finding) map[string]bool {
	m := map[string]bool{}
	for _, f := range fs {
		m[f.VulnID] = true
	}
	return m
}

// FindingsOf convertit des constats au format de l'API.
func FindingsOf(fs []store.Finding) []Finding {
	out := make([]Finding, 0, len(fs))
	for _, f := range fs {
		out = append(out, Finding{TargetID: f.TargetID, Node: f.Node, TargetName: f.TargetName, CoolifyName: f.CoolifyName,
			CoolifyProject: f.CoolifyProject, Ecosystem: f.Ecosystem, Package: f.Package, Version: f.Version, VulnID: f.VulnID,
			CVEs: nonNil(f.CVEs), Summary: f.Summary, Severity: f.Severity, Score: f.Score, Fixed: f.Fixed, FirstSeen: f.FirstSeen.UTC(),
			Priority: f.Priority, Level: f.Level(), KEV: f.KEV, Ransomware: f.Ransomware, EPSS: f.EPSS, Exposed: f.Exposed,
			Status: f.Status, StatusNote: f.Note, Until: timePtr(f.Until), Criticality: f.Criticality,
			Relevance: f.Relevance, Reasons: reasonsOf(f.Reasons), Impact: f.Impact, AlertStatus: impact.Status(f.CVEs, f.Fixed)})
	}
	return out
}

func reasonsOf(rs []relevance.Reason) []Reason {
	out := make([]Reason, len(rs))
	for i, r := range rs {
		out[i] = Reason{Code: r.Code, Text: r.Text, Basis: r.Basis}
	}
	return out
}

func (s *Server) findings(ctx context.Context, w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	f := store.FindingFilter{
		TargetID:    q.Get("target"),
		Severity:    strings.ToUpper(q.Get("severity")),
		Query:       q.Get("q"),
		FixableOnly: q.Get("fixable") == "1",
		KEVOnly:     q.Get("kev") == "1",
		Priority:    q.Get("priority"),
		Dismissed:   q.Get("dismissed") == "1",
		Limit:       min(atoiDefault(q.Get("limit"), 500), 5000),
	}
	// Sans paramètre, tous les constats sont renvoyés (contrat v0.2) ; le client choisit de masquer le bruit.
	switch rel := q.Get("relevance"); rel {
	case "", "all":
	case "noise", relevance.Relevant, relevance.Unlikely, relevance.Unused:
		f.Relevance = rel
	default:
		fail(w, http.StatusBadRequest, CodeInvalid, "pertinence inconnue (relevant, noise, unlikely, unused, all)")
		return
	}
	if f.Priority != "" && store.MinPriority(f.Priority) == 0 {
		fail(w, http.StatusBadRequest, CodeInvalid, "priorité inconnue (urgent, haute, moyenne)")
		return
	}
	if f.Severity != "" && osv.SeverityRank(f.Severity) >= len(osv.Severities) {
		fail(w, http.StatusBadRequest, CodeInvalid, "sévérité inconnue")
		return
	}
	fs, err := s.Store.Findings(ctx, f)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"findings": FindingsOf(fs)})
}

func (s *Server) vuln(ctx context.Context, w http.ResponseWriter, r *http.Request, _ string) {
	v, err := s.Store.GetVuln(ctx, r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, http.StatusNotFound, CodeNotFound, "faille inconnue")
		return
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	fs, err := s.Store.Findings(ctx, store.FindingFilter{VulnID: v.ID, Limit: 1000})
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, Vuln{ID: v.ID, Summary: v.Summary, Details: v.Details, Severity: v.Severity, Score: v.Score,
		CVEs: nonNil(v.CVEs), Published: v.Published.UTC(), Modified: v.Modified.UTC(), References: nonNil(v.References),
		Findings: FindingsOf(fs)})
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}
