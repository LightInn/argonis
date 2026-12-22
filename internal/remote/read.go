package remote

import (
	"cmp"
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
	// LastError : avertissements du dernier envoi, ou raison du dernier échec signalé
	// par le secondaire (machine silencieuse).
	LastError string `json:"last_error,omitempty"`
	// Hint : pour un secondaire silencieux sans raison signalée, ce que le principal en sait
	// et quoi faire sur la machine.
	Hint string `json:"hint,omitempty"`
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
	ID          string    `json:"id"`
	Node        string    `json:"node"`
	Kind        string    `json:"kind"`
	Name        string    `json:"name"`
	Image       string    `json:"image"`
	State       string    `json:"state"`
	PublicPorts []string  `json:"public_ports"`
	Packages    int       `json:"packages"`
	Counts      Counts    `json:"counts"`
	Relevant    Counts    `json:"relevant"` // failles pertinentes seulement
	Noise       int       `json:"noise"`    // masquées : probablement non atteignables ou non utilisées
	Coolify     *Coolify  `json:"coolify,omitempty"`
	Project     string    `json:"project,omitempty"`  // v0.5 : projet (Coolify, compose, Kubernetes)
	Platform    bool      `json:"platform,omitempty"` // v0.5 : composant de la plateforme
	Services    []Service `json:"services,omitempty"` // v0.11 : services installés sur la machine (cible host)
	Cluster     string    `json:"cluster,omitempty"`  // v0.12 : cluster Kubernetes d'un pod
	// ClusterName (v0.22) : un nom lisible quand cluster n'est qu'une empreinte (k8s-1a2b3c4d).
	ClusterName string `json:"cluster_name,omitempty"`
	// ProjectLabel (v0.22) : project à afficher, quand il porte cette empreinte.
	ProjectLabel string   `json:"project_label,omitempty"`
	Folder       string   `json:"folder,omitempty"` // dossier de la cible (règles ou choix à la main)
	Labels       []string `json:"labels,omitempty"` // étiquettes de la cible
	// Exposure : internal ou internet (déclarée par étiquette exposition:interne / exposition:internet,
	// sur la cible ou sa machine), private (constaté : aucune adresse publique sur la machine),
	// private_pod (constaté : pod publié par Kubernetes sur des adresses privées seulement),
	// absent : devinée par l'adresse d'écoute. Addresses : celles de la machine (cible host), ou
	// celles par lesquelles un pod publié se joint (nœuds, répartiteur) ; Cloud : le cloud à NAT
	// 1:1 qui l'héberge (aws, gcp, azure, oracle…).
	Exposure  string   `json:"exposure,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	Cloud     string   `json:"cloud,omitempty"`
	// NotExposed : la décision « cette cible n'est pas exposée » (absente : aucune).
	NotExposed *NotExposed `json:"not_exposed,omitempty"`
	// ServicesSummary : les services de la machine, comptés (absent sans service).
	ServicesSummary *ServicesSummary `json:"services_summary,omitempty"`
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
	Patches     []Patch   `json:"patches"`   // correctifs devenus disponibles ces 7 derniers jours
	// Folders : les dossiers de la flotte, tous (même quand ?folder= restreint le reste).
	Folders []Folder `json:"folders,omitempty"`
	// Folder : le dossier auquel la réponse est restreinte (?folder=), "" : aucun.
	Folder string `json:"folder,omitempty"`
	// Units (v0.22) : ce que compte chaque nombre (voir units.go).
	Units map[string]string `json:"units"`
}

// Folder résume un dossier.
type Folder struct {
	Name    string `json:"name"`
	Targets int    `json:"targets"`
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
	TargetID       string    `json:"target_id"`
	Node           string    `json:"node"`
	TargetName     string    `json:"target_name"`
	CoolifyName    string    `json:"coolify_name,omitempty"`
	CoolifyProject string    `json:"coolify_project,omitempty"`
	Project        string    `json:"project,omitempty"`       // v0.5
	Cluster        string    `json:"cluster,omitempty"`       // v0.12 : cluster Kubernetes d'un pod
	ClusterName    string    `json:"cluster_name,omitempty"`  // v0.22, comme Target.ClusterName
	ProjectLabel   string    `json:"project_label,omitempty"` // v0.22, comme Target.ProjectLabel
	Ecosystem      string    `json:"ecosystem"`
	Package        string    `json:"package"`
	Binaries       []string  `json:"binaries,omitempty"` // paquets binaires installés pour ce paquet source (qemu-utils pour qemu)
	Version        string    `json:"version"`
	VulnID         string    `json:"vuln_id"`
	Versions       []string  `json:"versions,omitempty"` // argonis mcp seulement : versions réunies sur cette ligne
	CVEs           []string  `json:"cves"`
	CVEsTotal      int       `json:"cves_total,omitempty"` // argonis mcp seulement : la liste cves est coupée
	Summary        string    `json:"summary"`
	Severity       string    `json:"severity"`
	Score          float64   `json:"score"`
	Fixed          string    `json:"fixed"`
	FirstSeen      time.Time `json:"first_seen"`
	Priority       int       `json:"priority"`       // 0 à 100
	Level          string    `json:"priority_level"` // urgent, haute, moyenne, basse
	KEV            bool      `json:"kev"`
	Ransomware     bool      `json:"ransomware"`
	EPSS           float64   `json:"epss"`
	// Inherited (v0.22) : la CVE en alias, exploitée dans un autre logiciel que ce paquet : kev et epss
	// n'en tiennent pas compte ; absent sinon.
	Inherited string `json:"exploitation_inherited,omitempty"`
	// Advisories (v0.22) : les avis groupés de la distribution qui citent cette faille (USN, LSN, DSA).
	Advisories []string `json:"advisories,omitempty"`
	Exposed    bool     `json:"exposed"`
	// ExposureUnsure : exposed n'est qu'une hypothèse (port publié, aucune adresse publique lue).
	ExposureUnsure bool       `json:"exposure_unsure,omitempty"`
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
	// FixAvailable (v0.22) : une version corrigée est publiée ; elle n'est pas installée ici.
	FixAvailable bool `json:"fix_available"`
	// Stage : étape du cycle de vie (exposed, upstream, available), v0.5.
	Stage string `json:"stage"`
	// Folder et Labels : dossier et étiquettes de la cible.
	Folder string   `json:"folder,omitempty"`
	Labels []string `json:"labels,omitempty"`
	// Path (v0.20) : par où la dépendance arrive, d'après le lockfile (« strapi >
	// @vitejs/plugin-react > vite ») ; absent si inconnu.
	Path string `json:"path,omitempty"`
	// Suggested (v0.20) : la décision qu'Argonis propose pour un constat qu'il range hors
	// d'atteinte sur un fait constaté (POST /api/v1/triage, avec group pour tout son groupe).
	Suggested *Suggestion `json:"suggested,omitempty"`
}

// Suggestion : une décision proposée, jamais enregistrée sans l'accord de l'utilisateur.
type Suggestion struct {
	Status string `json:"status"` // false_positive (code visé absent ou non exécuté) ou accepted
	Note   string `json:"note"`
}

// Patch est un correctif devenu disponible : des failles qui deviennent corrigeables
// (kind vuln), ou une nouvelle version d'une image ou d'un chart (kind version).
type Patch struct {
	At      time.Time `json:"at"`
	Kind    string    `json:"kind"`
	Subject string    `json:"subject"`
	Summary string    `json:"summary"`
	IDs     []string  `json:"ids"`
	// IDsTotal : argonis mcp seulement, la liste ids est coupée.
	IDsTotal int  `json:"ids_total,omitempty"`
	Urgent   bool `json:"urgent"`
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
	now := time.Now()
	out := Summary{
		Instance: instance, Version: version, GeneratedAt: now.UTC(), Counts: countsOf(ov.Counts),
		Relevant: countsOf(ov.Relevant), Noise: ov.Noise, UrgentRel: ov.UrgentRelevant, Urgent: ov.Urgent, Exploited: ov.Exploited, Dismissed: ov.Dismissed, Nodes: []Node{}, Targets: []Target{}, Units: summaryUnits,
	}
	if err := addFleet(ctx, st, &out, now); err != nil {
		return Summary{}, err
	}
	for _, t := range ov.Targets {
		out.Targets = append(out.Targets, targetOf(t))
	}
	if err := addServices(ctx, st, out.Targets); err != nil {
		return Summary{}, err
	}
	folders, err := st.Folders(ctx, store.ScopeOf(ctx))
	if err != nil {
		return Summary{}, err
	}
	out.Folder = store.FolderScope(ctx)
	for _, f := range folders {
		if !Limited(ctx) || f.Name == out.Folder {
			out.Folders = append(out.Folders, Folder{Name: f.Name, Targets: f.Targets})
		}
	}
	if err := addTrends(ctx, st, &out, now); err != nil {
		return Summary{}, err
	}
	return out, nil
}

// addFleet ajoute la dernière analyse et les machines. Un appareil limité à un dossier n'en
// voit rien : elles regardent toute la flotte, et leurs messages nomment les machines.
func addFleet(ctx context.Context, st *store.Store, out *Summary, now time.Time) error {
	if Limited(ctx) {
		return nil
	}
	nodes, err := st.Nodes(ctx, store.ScopeOf(ctx))
	if err != nil {
		return err
	}
	scans, err := st.Scans(ctx, store.ScopeOf(ctx), 5)
	if err != nil {
		return err
	}
	for _, sc := range scans {
		if sc.Status != "running" {
			out.LastScan = &Scan{Kind: sc.Kind, Status: sc.Status, FinishedAt: sc.FinishedAt.UTC(), Message: sc.Message}
			break
		}
	}
	for _, n := range nodes {
		out.Nodes = append(out.Nodes, Node{
			Name: n.Name, Role: n.Role, LastSeen: n.LastSeen.UTC(), Silent: n.Silent(now),
			Revoked: n.Revoked, Version: n.Version, Targets: n.Targets, LastError: n.LastError, Hint: n.SilenceHint(now),
		})
	}
	return nil
}

// projectLabel : « boutique (k8s-1a2b3c4d) » se lit « boutique (cluster de srv-a) » ; "" : project se
// lit tel quel.
func projectLabel(project, cluster, name string) string {
	base, ok := strings.CutSuffix(project, " ("+cluster+")")
	if !ok || name == "" {
		return ""
	}
	return base + " (" + name + ")"
}

// targetOf décrit une cible de la vue d'ensemble.
func targetOf(t store.TargetSummary) Target {
	tt := Target{
		ID: t.ID, Node: t.Node, Kind: t.Kind, Name: t.Name, Image: t.Image, State: t.State,
		PublicPorts: nonNil(t.PublicPorts), Packages: t.Packages, Counts: countsOf(t.Counts),
		Relevant: countsOf(t.Relevant), Noise: t.Noise, Project: t.Project, Platform: t.Platform, Cluster: cmp.Or(store.ClusterOf(t.Deploy), store.NodeCluster(t.Kind, t.Deploy)), ClusterName: t.ClusterName, ProjectLabel: projectLabel(t.Project, store.ClusterOf(t.Deploy), t.ClusterName),
		Folder: t.Folder, Labels: t.Labels, Exposure: t.Exposure, Addresses: t.Addresses, Cloud: t.Cloud,
		NotExposed: notExposedOf(t.NotExposed),
	}
	if t.CoolifyUUID != "" {
		tt.Coolify = &Coolify{Name: t.CoolifyName, Kind: t.CoolifyKind, Project: t.CoolifyProject, FQDN: t.CoolifyFQDN, Git: t.CoolifyGit}
	}
	return tt
}

// addTrends ajoute les nouveautés (24 h, 7 j), les cinq cibles les plus à risque et le
// journal des correctifs. Calculés sur tous les constats (et non les 5 000 premiers), une
// fois par instantané.
func addTrends(ctx context.Context, st *store.Store, out *Summary, now time.Time) error {
	var err error
	if out.New24h, _, err = st.Recent(ctx, now.Add(-24*time.Hour), 0); err != nil {
		return err
	}
	if out.New7d, _, err = st.Recent(ctx, now.Add(-7*24*time.Hour), 0); err != nil {
		return err
	}
	risks, err := st.Risks(ctx)
	if err != nil {
		return err
	}
	out.TopRisks = []Risk{}
	for _, r := range risks[:min(5, len(risks))] {
		out.TopRisks = append(out.TopRisks, Risk{
			TargetID: r.ID, Name: r.Name, Project: r.Project, Node: r.Node, Urgent: r.Urgent,
			KEV: r.KEV, Total: r.Total, MaxPriority: r.Max, Exposed: r.Exposed,
		})
	}
	out.Patches = []Patch{}
	if Limited(ctx) {
		return nil // le journal des correctifs nomme les cibles de toute la flotte
	}
	patches, err := st.PatchLog(ctx, store.ScopeOf(ctx), now.Add(-store.PatchKeep))
	if err != nil {
		return err
	}
	for _, p := range patches {
		out.Patches = append(out.Patches, Patch{At: p.At.UTC(), Kind: p.Kind, Subject: p.Subject, Summary: p.Summary, IDs: nonNil(p.IDs), Urgent: p.Urgent})
	}
	return nil
}

// FindingsOf convertit des constats au format de l'API.
func FindingsOf(fs []store.Finding) []Finding {
	out := make([]Finding, 0, len(fs))
	for _, f := range fs {
		out = append(out, Finding{
			TargetID: f.TargetID, Node: f.Node, TargetName: f.TargetName, CoolifyName: f.CoolifyName,
			CoolifyProject: f.CoolifyProject, Project: f.Project, Cluster: store.ClusterOf(f.Deploy), ClusterName: f.ClusterName, ProjectLabel: projectLabel(f.Project, store.ClusterOf(f.Deploy), f.ClusterName), Ecosystem: f.Ecosystem, Package: f.Package, Binaries: f.Binaries, Version: f.Version, VulnID: f.VulnID,
			CVEs: nonNil(f.CVEs), Summary: f.Summary, Severity: f.Severity, Score: f.Score, Fixed: f.Fixed, FirstSeen: f.FirstSeen.UTC(),
			Priority: f.Priority, Level: f.Level(), KEV: f.KEV, Ransomware: f.Ransomware, EPSS: f.EPSS, Inherited: f.Inherited, Advisories: f.Refs, Exposed: f.Exposed, ExposureUnsure: f.ExposureUnsure,
			Status: f.Status, StatusNote: f.Note, Until: timePtr(f.Until), Criticality: f.Criticality,
			Relevance: f.Relevance, Reasons: reasonsOf(f.Reasons), Impact: f.Impact, AlertStatus: impact.Status(f.CVEs, f.Fixed), FixAvailable: f.Fixed != "", Stage: f.Stage(),
			Folder: f.Folder, Labels: f.Labels, Path: f.Path, Suggested: suggestionOf(&f),
		})
	}
	return out
}

func suggestionOf(f *store.Finding) *Suggestion {
	st, note := store.Suggest(f)
	if st == "" || f.Status != store.StatusOpen {
		return nil
	}
	return &Suggestion{Status: st, Note: note}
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
		Project:     q.Get("project"),
		Severity:    strings.ToUpper(q.Get("severity")),
		Query:       q.Get("q"),
		FixableOnly: q.Get("fixable") == "1",
		KEVOnly:     q.Get("kev") == "1",
		Priority:    q.Get("priority"),
		Dismissed:   q.Get("dismissed") == "1",
		Offset:      max(atoiDefault(q.Get("offset"), 0), 0),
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

// Remediation décrit l'étape d'un constat et ses options de remédiation (v0.5).
type Remediation struct {
	Finding    Finding        `json:"finding"`
	Stage      string         `json:"stage"`
	StageLabel string         `json:"stage_label"`
	Role       string         `json:"role"`   // rôle déclaré ou deviné de la cible
	Outage     string         `json:"outage"` // coupure tolérée déclarée ("" : non déclarée)
	Remedies   []store.Remedy `json:"remedies"`
}

// Announcement est une pré-annonce de la veille (v0.5).
type Announcement struct {
	Title     string     `json:"title"`
	Link      string     `json:"link,omitempty"`
	Summary   string     `json:"summary,omitempty"`
	Feed      string     `json:"feed"`
	Published *time.Time `json:"published,omitempty"`
	SeenAt    time.Time  `json:"seen_at"`
	Matches   []string   `json:"matches"` // paquets ou images de l'inventaire cités
}

// AnnouncementsOf convertit des pré-annonces au format de l'API.
func AnnouncementsOf(as []store.Announcement) []Announcement {
	out := make([]Announcement, 0, len(as))
	for _, a := range as {
		out = append(out, Announcement{
			Title: a.Title, Link: a.Link, Summary: a.Summary, Feed: a.Feed, Published: timePtr(a.Published),
			SeenAt: a.SeenAt.UTC(), Matches: nonNil(a.Matches),
		})
	}
	return out
}

func (s *Server) announcements(ctx context.Context, w http.ResponseWriter, r *http.Request, _ string) {
	as, err := s.Store.Announcements(ctx, r.URL.Query().Get("matched") == "1", min(max(atoiDefault(r.URL.Query().Get("limit"), 100), 1), 500))
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"announcements": AnnouncementsOf(as)})
}

// ErrNoFinding signale un constat inconnu.
var ErrNoFinding = errors.New("constat inconnu (cible et faille)")

// BuildRemediation calcule les options de remédiation d'un constat (cible, faille).
func BuildRemediation(ctx context.Context, st *store.Store, targetID, vulnID string) (Remediation, error) {
	fs, err := st.Findings(ctx, store.FindingFilter{TargetID: targetID, VulnID: vulnID, All: true, Limit: 1})
	if err != nil {
		return Remediation{}, err
	}
	if len(fs) == 0 || targetID == "" || vulnID == "" {
		return Remediation{}, ErrNoFinding
	}
	f := fs[0]
	details := ""
	if v, err := st.GetVuln(ctx, store.ScopeOf(ctx), f.VulnID); err == nil {
		details = v.Details
	}
	return Remediation{
		Finding: FindingsOf(fs)[0], Stage: f.Stage(), StageLabel: f.StageLabel(), Role: f.Role, Outage: f.Outage,
		Remedies: f.Remedies(details),
	}, nil
}

func (s *Server) remediation(ctx context.Context, w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	out, err := BuildRemediation(ctx, s.Store, q.Get("target"), q.Get("vuln"))
	if errors.Is(err, ErrNoFinding) {
		fail(w, http.StatusNotFound, CodeNotFound, err.Error())
		return
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) vuln(ctx context.Context, w http.ResponseWriter, r *http.Request, _ string) {
	v, err := s.Store.GetVuln(ctx, store.ScopeOf(ctx), r.PathValue("id"))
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
	writeJSON(w, http.StatusOK, Vuln{
		ID: v.ID, Summary: v.Summary, Details: v.Details, Severity: v.Severity, Score: v.Score,
		CVEs: nonNil(v.CVEs), Published: v.Published.UTC(), Modified: v.Modified.UTC(), References: nonNil(v.References),
		Findings: FindingsOf(fs),
	})
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}
