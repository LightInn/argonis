// Package mcpserver expose Argonis à un assistant IA par le protocole MCP, en lecture
// seule : synthèse, constats priorisés, cibles et fiches de failles. Il tourne sur
// l'entrée et la sortie standard (argonis mcp), lancé par exemple à travers SSH ; il
// n'ouvre aucun port et n'écrit jamais dans la base.
package mcpserver

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/remote"
	"github.com/LightInn/argonis/internal/store"
)

// Instructions est le mode d'emploi donné à l'assistant.
const Instructions = `Argonis surveille les failles (CVE) des machines et conteneurs d'un serveur Coolify.
Commencez par argonis_summary, puis argonis_findings (triés par priorité, de 0 à 100 :
gravité CVSS, exploitation réelle KEV, probabilité EPSS, exposition, criticité de la cible).
alert_status « patchée » veut dire qu'un correctif est publié (fix_available), pas que la machine est corrigée : un constat présent n'est pas corrigé ici. cluster_name est le nom lisible d'un cluster, et project_label le projet à afficher : dites-les à la place de l'identifiant k8s-… ; project garde sa valeur pour les filtres.
Les failles écartées par un humain (faux positif, risque accepté, report) sont exclues par défaut.
Les failles probablement non atteignables ou non utilisées (outil système de l'image, fonctionnalité annexe, paquet Go non lié, dépendance de dev…) sont aussi masquées par défaut ; relevance=noise ou all les montre, chacune avec sa raison (constatée ou supposée).
Pour un constat, argonis_remediation donne l'étape du cycle de vie (exposé, corrigé en amont, installable) et les options de remédiation, la plus adaptée marquée recommended.
argonis_intrusion donne l'état du contrôle d'intrusion : un signal ouvert est un signe possible d'une intrusion déjà en place, à traiter avant les failles ; une machine dont le contrôle est « impossible » ou dont la référence est à valider n'est pas déclarée propre (un contrôle « indisponible ici », unavailable, ne l'empêche pas : dites-le simplement). Dans une référence à valider, présentez d'abord les éléments à regarder (pending_entries, avec leur reason) ; les éléments démontrablement d'origine (paquet non modifié, compte système) sont comptés dans pending_expected. Sur un serveur déjà rempli, pending_lots range cette liste en lots (single : ce qui donne un accès, à relire seul) ; monitored vrai : la machine est surveillée même si des éléments attendent encore.
Tout est en lecture seule : proposez les corrections, l'utilisateur les applique.`

// New prépare le serveur MCP.
func New(st *store.Store, instance, version string) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "argonis", Title: "Argonis", Version: version},
		&mcp.ServerOptions{Instructions: Instructions})
	ro := &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: new(false)}
	h := handlers{st: st, instance: instance, version: version}

	mcp.AddTool(s, &mcp.Tool{
		Name: "argonis_summary", Title: "Vue d'ensemble",
		Description: "Compteurs par sévérité, failles urgentes et exploitées, machines (dont silencieuses), cibles les plus menacées (top_risks) et dernière analyse. Les cibles sont comptées (targets_total) ; pour les lister : targets=true, ou un filtre node, project, query.",
		Annotations: ro,
	}, h.summary)
	mcp.AddTool(s, &mcp.Tool{
		Name: "argonis_findings", Title: "Failles priorisées",
		Description: "Liste les constats (paquet vulnérable sur une cible), du plus prioritaire au moins prioritaire, avec filtres. versions : les versions du paquet réunies sur une ligne ; cves_total : la liste cves est coupée, la fiche (argonis_vuln) l'a entière ; fix_available : un correctif est publié, pas forcément installé.",
		Annotations: ro,
	}, h.findings)
	mcp.AddTool(s, &mcp.Tool{
		Name: "argonis_target", Title: "Détail d'une cible",
		Description: "Une cible (hôte ou conteneur, avec son application Coolify) et ses failles ; pour une machine, ses services installés hors conteneur (version, écoute publique, fin de support). L'identifiant vient de argonis_summary (targets=true) ou d'un constat.",
		Annotations: ro,
	}, h.target)
	mcp.AddTool(s, &mcp.Tool{
		Name: "argonis_vuln", Title: "Fiche d'une faille",
		Description: "Fiche OSV d'une faille (résumé, détails, références) et les cibles touchées. Accepte un identifiant OSV, GHSA ou CVE.",
		Annotations: ro,
	}, h.vuln)
	mcp.AddTool(s, &mcp.Tool{
		Name: "argonis_remediation", Title: "Options de remédiation",
		Description: "Pour un constat (cible + faille) : étape du cycle de vie et options (mettre à jour, contourner, réduire l'exposition, couper, reporter, non concerné), avec la plus adaptée marquée recommended. Tient compte du correctif, du contournement décrit par l'avis, de l'exposition et de la topologie déclarée.",
		Annotations: ro,
	}, h.remediation)
	mcp.AddTool(s, &mcp.Tool{
		Name: "argonis_intrusion", Title: "Contrôle d'intrusion",
		Description: "Résultat du contrôle quotidien des signes d'intrusion sur chaque machine (comptes ou clés SSH ajoutés, tâches planifiées, ports, connexions) : dernier passage et ce qu'il a coûté, contrôles impossibles ou indisponibles, référence à valider (ce qui mérite un regard d'abord, l'origine démontrée comptée à part), et signaux ouverts avec leur gravité ; pour un port, program nomme le programme qui l'écoute (processus, unité, paquet, conteneur ou pod). Lecture seule : valider une référence ou trier un signal se fait dans le dashboard.",
		Annotations: ro,
	}, h.intrusion)
	return s
}

type handlers struct {
	st                *store.Store
	instance, version string
}

// SummaryInput restreint la vue d'ensemble à un dossier, et demande ses cibles.
type SummaryInput struct {
	Folder string `json:"folder,omitempty" jsonschema:"dossier (voir folders dans argonis_summary) ; - pour les cibles sans dossier"`
	Label  string `json:"label,omitempty" jsonschema:"étiquette des cibles, par exemple env:prod"`

	Targets bool   `json:"targets,omitempty" jsonschema:"lister aussi les cibles (sinon seulement comptées), par pages ; un filtre node, project ou query les liste d'office"`
	Node    string `json:"node,omitempty" jsonschema:"cibles d'une machine"`
	Project string `json:"project,omitempty" jsonschema:"cibles d'un projet"`
	Query   string `json:"query,omitempty" jsonschema:"cibles dont l'identifiant, le nom, l'application ou le projet contient ce texte"`
	Limit   int    `json:"limit,omitempty" jsonschema:"cibles par page, 50 par défaut, 200 au plus"`
	Offset  int    `json:"offset,omitempty" jsonschema:"cibles à sauter (next_offset de la page précédente)"`
}

// inFolder restreint les lectures à un dossier et à une étiquette ("" : toutes).
func inFolder(ctx context.Context, folder, label string) context.Context {
	if folder != "" {
		ctx = store.WithFolder(ctx, folder)
	}
	if label != "" {
		ctx = store.WithLabel(ctx, label)
	}
	return ctx
}

// FindingsInput filtre les constats.
type FindingsInput struct {
	Priority string `json:"priority,omitempty" jsonschema:"niveau minimal : urgent, haute ou moyenne"`
	Severity string `json:"severity,omitempty" jsonschema:"CRITICAL, HIGH, MEDIUM, LOW ou UNKNOWN"`
	Target   string `json:"target,omitempty" jsonschema:"identifiant de cible (voir argonis_summary)"`
	Project  string `json:"project,omitempty" jsonschema:"nom de projet (voir project des cibles dans argonis_summary)"`
	Query    string `json:"query,omitempty" jsonschema:"recherche libre : CVE, paquet, résumé"`
	KEV      bool   `json:"kev,omitempty" jsonschema:"seulement les failles exploitées en conditions réelles (catalogue KEV)"`
	Fixable  bool   `json:"fixable,omitempty" jsonschema:"seulement celles qui ont un correctif"`
	Dismiss  bool   `json:"dismissed,omitempty" jsonschema:"seulement les failles écartées par un humain"`
	Relevant string `json:"relevance,omitempty" jsonschema:"pertinence : relevant (défaut, masque le bruit), noise (failles probablement non atteignables ou non utilisées), unlikely, unused ou all"`
	Limit    int    `json:"limit,omitempty" jsonschema:"nombre maximal de constats, 50 par défaut, 500 au plus"`
	Folder   string `json:"folder,omitempty" jsonschema:"dossier (voir folders dans argonis_summary) ; - pour les cibles sans dossier"`
	Label    string `json:"label,omitempty" jsonschema:"étiquette des cibles, par exemple env:prod"`
}

// FindingsOutput est la liste renvoyée.
type FindingsOutput struct {
	Findings  []remote.Finding `json:"findings"`
	Truncated bool             `json:"truncated" jsonschema:"vrai si la limite a coupé la liste"`
}

func (h handlers) findings(ctx context.Context, _ *mcp.CallToolRequest, in FindingsInput) (*mcp.CallToolResult, FindingsOutput, error) {
	f, err := filter(in)
	if err != nil {
		return nil, FindingsOutput{}, err
	}
	fs, err := h.st.Findings(inFolder(ctx, in.Folder, in.Label), f)
	if err != nil {
		return nil, FindingsOutput{}, err
	}
	var out FindingsOutput
	if len(fs) > f.Limit-1 {
		fs, out.Truncated = fs[:f.Limit-1], true
	}
	out.Findings = compactFindings(remote.FindingsOf(fs))
	return nil, out, nil
}

func filter(in FindingsInput) (store.FindingFilter, error) {
	limit := in.Limit
	if limit <= 0 {
		limit = 50
	}
	f := store.FindingFilter{
		TargetID: in.Target, Project: in.Project, Severity: strings.ToUpper(in.Severity), Query: in.Query, KEVOnly: in.KEV,
		FixableOnly: in.Fixable, Dismissed: in.Dismiss, Priority: in.Priority, Limit: min(limit, 500) + 1,
	}
	switch in.Relevant {
	case "", relevance.Relevant:
		f.Relevance = relevance.Relevant
	case "all":
	case "noise", relevance.Unlikely, relevance.Unused:
		f.Relevance = in.Relevant
	default:
		return f, fmt.Errorf("pertinence inconnue : %q (relevant, noise, unlikely, unused, all)", in.Relevant)
	}
	if f.Severity != "" && osv.SeverityRank(f.Severity) >= len(osv.Severities) {
		return f, fmt.Errorf("sévérité inconnue : %q", in.Severity)
	}
	if f.Priority != "" && store.MinPriority(f.Priority) == 0 {
		return f, fmt.Errorf("priorité inconnue : %q (urgent, haute, moyenne)", in.Priority)
	}
	return f, nil
}

// RemediationInput désigne un constat.
type RemediationInput struct {
	Target string `json:"target" jsonschema:"identifiant de la cible (target_id d'un constat)"`
	Vuln   string `json:"vuln" jsonschema:"identifiant de la faille (vuln_id d'un constat)"`
}

func (h handlers) remediation(ctx context.Context, _ *mcp.CallToolRequest, in RemediationInput) (*mcp.CallToolResult, remote.Remediation, error) {
	out, err := remote.BuildRemediation(ctx, h.st, strings.TrimSpace(in.Target), strings.TrimSpace(in.Vuln))
	return nil, out, err
}

// IDInput désigne une cible ou une faille.
type IDInput struct {
	ID string `json:"id" jsonschema:"identifiant"`
}

// TargetOutput décrit une cible et ses failles.
type TargetOutput struct {
	ID          string           `json:"id"`
	Node        string           `json:"node"`
	Kind        string           `json:"kind"`
	Name        string           `json:"name"`
	Image       string           `json:"image,omitempty"`
	State       string           `json:"state,omitempty"`
	Present     bool             `json:"present"`
	PublicPorts []string         `json:"public_ports"`
	Exposed     bool             `json:"exposed"`
	Criticality string           `json:"criticality"`
	Coolify     *remote.Coolify  `json:"coolify,omitempty"`
	Packages    int              `json:"packages"`
	Counts      remote.Counts    `json:"counts"`
	ScanError   string           `json:"scan_error,omitempty"`
	Findings    []remote.Finding `json:"findings"`
	// Services : sur une machine, les services installés hors conteneur (PostgreSQL, nginx…),
	// leur état, leurs adresses d'écoute et la fin de support de leur branche.
	Services        []remote.Service        `json:"services,omitempty"`
	ServicesSummary *remote.ServicesSummary `json:"services_summary,omitempty"`
}

func (h handlers) target(ctx context.Context, _ *mcp.CallToolRequest, in IDInput) (*mcp.CallToolResult, TargetOutput, error) {
	t, err := h.st.TargetSummary(ctx, in.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, TargetOutput{}, fmt.Errorf("cible inconnue : %q (identifiants dans argonis_summary)", in.ID)
	}
	if err != nil {
		return nil, TargetOutput{}, err
	}
	crit, err := h.st.Criticality(ctx, t.ID)
	if err != nil {
		return nil, TargetOutput{}, err
	}
	fs, err := h.st.Findings(ctx, store.FindingFilter{TargetID: t.ID, Limit: 500})
	if err != nil {
		return nil, TargetOutput{}, err
	}
	c := t.Counts
	out := TargetOutput{
		ID: t.ID, Node: t.Node, Kind: t.Kind, Name: t.Name, Image: t.Image, State: t.State, Present: t.Present,
		PublicPorts: append([]string{}, t.PublicPorts...), Exposed: t.Exposed || (!t.Present && store.Exposed(t.PublicPorts, t.CoolifyFQDN)), Criticality: crit,
		Packages: t.Packages, ScanError: t.SourceError, Findings: compactFindings(remote.FindingsOf(fs)),
		Counts: remote.Counts{Critical: c.Critical, High: c.High, Medium: c.Medium, Low: c.Low, Unknown: c.Unknown, Fixable: c.Fixable},
	}
	if t.CoolifyUUID != "" {
		out.Coolify = &remote.Coolify{Name: t.CoolifyName, Kind: t.CoolifyKind, Project: t.CoolifyProject, FQDN: t.CoolifyFQDN, Git: t.CoolifyGit}
	}
	if t.Kind == store.KindHost {
		v, err := h.st.HostServicesView(ctx, t.ID)
		if err != nil {
			return nil, TargetOutput{}, err
		}
		out.Services, out.ServicesSummary = remote.ServicesOf(v)
	}
	return nil, out, nil
}

// VulnOutput est la fiche d'une faille.
type VulnOutput struct {
	ID         string           `json:"id"`
	Summary    string           `json:"summary"`
	Details    string           `json:"details"`
	Severity   string           `json:"severity"`
	Score      float64          `json:"score"`
	CVEs       []string         `json:"cves"`
	References []string         `json:"references"`
	Findings   []remote.Finding `json:"findings" jsonschema:"cibles touchées, écartées comprises"`
}

// citingCVE cherche, parmi les failles présentes, la fiche OSV qui cite cette CVE ("" sinon).
func (h handlers) citingCVE(ctx context.Context, cve string) string {
	fs, err := h.st.Findings(ctx, store.FindingFilter{Query: cve, All: true, Limit: 50})
	if err != nil {
		return ""
	}
	found := ""
	for _, f := range fs {
		if slices.ContainsFunc(f.CVEs, func(c string) bool { return strings.EqualFold(c, cve) }) {
			found = f.VulnID
		}
	}
	return found
}

func (h handlers) vuln(ctx context.Context, _ *mcp.CallToolRequest, in IDInput) (*mcp.CallToolResult, VulnOutput, error) {
	id := strings.TrimSpace(in.ID)
	v, err := h.st.GetVuln(ctx, store.WholeFleet, id)
	if errors.Is(err, sql.ErrNoRows) && strings.HasPrefix(strings.ToUpper(id), "CVE-") {
		if osvID := h.citingCVE(ctx, id); osvID != "" {
			v, err = h.st.GetVuln(ctx, store.WholeFleet, osvID)
		}
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, VulnOutput{}, fmt.Errorf("faille inconnue ici : %q (seules les failles détectées sur ces machines sont connues)", id)
	}
	if err != nil {
		return nil, VulnOutput{}, err
	}
	fs, err := h.st.Findings(ctx, store.FindingFilter{VulnID: v.ID, All: true, Limit: 500})
	if err != nil {
		return nil, VulnOutput{}, err
	}
	return nil, VulnOutput{
		ID: v.ID, Summary: v.Summary, Details: v.Details, Severity: v.Severity, Score: v.Score,
		CVEs: append([]string{}, v.CVEs...), References: append([]string{}, v.References...), Findings: compactFindings(remote.FindingsOf(fs)),
	}, nil
}
