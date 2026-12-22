package mcpserver

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/LightInn/argonis/internal/remote"
)

// Un assistant lit une réponse d'un trait : au-delà d'une limite, il la découpe ou passe à côté
// (issue 53). Les listes longues sont donc coupées avec leur total, ou données sur demande.

// maxIDs : les identifiants (CVE, avis, paquets) montrés d'une liste ; le total est à côté.
const maxIDs = 5

// maxTargets, defaultTargets : la page de cibles d'argonis_summary.
const maxTargets, defaultTargets = 200, 50

// SummaryOutput est la vue d'ensemble : les cibles y sont comptées, et listées sur demande.
type SummaryOutput struct {
	remote.Summary

	Targets      []TargetLine `json:"targets,omitempty" jsonschema:"page de cibles, avec targets=true"`
	TargetsTotal int          `json:"targets_total" jsonschema:"cibles qui passent les filtres"`
	NextOffset   int          `json:"next_offset,omitempty" jsonschema:"offset de la page suivante ; absent : c'est la dernière"`
}

// TargetLine résume une cible ; le reste est dans argonis_target.
type TargetLine struct {
	ID           string        `json:"id"`
	Node         string        `json:"node"`
	Kind         string        `json:"kind"`
	Name         string        `json:"name"`
	Application  string        `json:"application,omitempty"`
	Project      string        `json:"project,omitempty"`
	ProjectLabel string        `json:"project_label,omitempty"`
	ClusterName  string        `json:"cluster_name,omitempty"`
	Folder       string        `json:"folder,omitempty"`
	Relevant     remote.Counts `json:"relevant"`
	Noise        int           `json:"noise"`
}

func lineOf(t *remote.Target) TargetLine {
	l := TargetLine{
		ID: t.ID, Node: t.Node, Kind: t.Kind, Name: t.Name, Project: t.Project, ProjectLabel: t.ProjectLabel, ClusterName: cmp.Or(t.ClusterName, t.Cluster),
		Folder: t.Folder, Relevant: t.Relevant, Noise: t.Noise,
	}
	if t.Coolify != nil {
		l.Application, l.Project = t.Coolify.Name, cmp.Or(l.Project, t.Coolify.Project)
	}
	return l
}

func (l *TargetLine) matches(in *SummaryInput) bool {
	q := strings.ToLower(strings.TrimSpace(in.Query))
	return (in.Node == "" || l.Node == in.Node) && (in.Project == "" || l.Project == in.Project) &&
		(q == "" || strings.Contains(strings.ToLower(l.ID+"\n"+l.Name+"\n"+l.Application+"\n"+l.Project), q))
}

func (h handlers) summary(ctx context.Context, _ *mcp.CallToolRequest, in SummaryInput) (*mcp.CallToolResult, SummaryOutput, error) {
	s, err := remote.BuildSummary(inFolder(ctx, in.Folder, in.Label), h.st, h.instance, h.version)
	if err != nil {
		return nil, SummaryOutput{}, err
	}
	var lines []TargetLine
	for i := range s.Targets {
		if l := lineOf(&s.Targets[i]); l.matches(&in) {
			lines = append(lines, l)
		}
	}
	s.Targets = nil
	for i := range s.Patches {
		s.Patches[i].IDs, s.Patches[i].IDsTotal = firstIDs(s.Patches[i].IDs)
	}
	out := SummaryOutput{Summary: s, TargetsTotal: len(lines)}
	// Un filtre de cibles les demande.
	if in.Targets || in.Node != "" || in.Project != "" || in.Query != "" {
		from := min(max(in.Offset, 0), len(lines))
		to := min(from+min(cmp.Or(max(in.Limit, 0), defaultTargets), maxTargets), len(lines))
		out.Targets = lines[from:to]
		if to < len(lines) {
			out.NextOffset = to
		}
	}
	return nil, out, nil
}

// firstIDs coupe une liste longue ; total vaut 0 quand rien n'est coupé.
func firstIDs(ids []string) (kept []string, total int) {
	if len(ids) <= maxIDs {
		return ids, 0
	}
	return slices.Clone(ids[:maxIDs]), len(ids)
}

// compactFindings réunit les versions d'un même paquet touchées par la même faille sur une cible (le
// même correctif, la même décision), et coupe les longues listes d'identifiants.
func compactFindings(fs []remote.Finding) []remote.Finding {
	out := make([]remote.Finding, 0, len(fs))
	at := map[[7]string]int{}
	for i := range fs {
		f := fs[i]
		k := [7]string{f.TargetID, f.Ecosystem, f.Package, f.VulnID, f.Fixed, f.Status, f.Relevance}
		if j, ok := at[k]; ok {
			o := &out[j]
			if len(o.Versions) == 0 {
				o.Versions = []string{o.Version}
			}
			if !slices.Contains(o.Versions, f.Version) {
				o.Versions = append(o.Versions, f.Version)
			}
			continue
		}
		at[k] = len(out)
		f.CVEs, f.CVEsTotal = firstIDs(f.CVEs)
		f.Advisories, _ = firstIDs(f.Advisories)
		f.Binaries, _ = firstIDs(f.Binaries)
		out = append(out, f)
	}
	for i := range out {
		if len(out[i].Versions) == 1 {
			out[i].Versions = nil
		}
	}
	return out
}
