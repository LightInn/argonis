package ingest

import (
	"regexp"
	"strings"

	"github.com/LightInn/argonis/internal/report"
)

// sourcesOf : le relevé des moteurs de conteneurs d'un rapport, nettoyé. Un secondaire plus
// ancien n'en envoie pas : une liste des conteneurs en échec (DockerOK faux) devient alors une
// source « conteneurs » dont l'erreur est le texte de ses avertissements.
func sourcesOf(r *report.Report) []report.Source {
	if r.Sources == nil {
		if r.DockerOK {
			return nil
		}
		return []report.Source{{Kind: report.SourceContainers, Error: clipText(strings.Join(r.Warnings, " ; "), 1000)}}
	}
	out := make([]report.Source, 0, min(len(r.Sources), 16))
	for _, s := range r.Sources {
		if len(out) == 16 || !knownRuntimeSource(s.Kind) {
			continue
		}
		s.Name = clipDeploy(&report.Deploy{Cluster: s.Name}).Cluster
		if s.Node != "" && !kubeNodeName.MatchString(s.Node) {
			s.Node = ""
		}
		if !kubeconfigPath.MatchString(s.Kubeconfig) {
			s.Kubeconfig = "" // repris dans une commande : un chemin, rien d'autre
		}
		s.Error = clipText(s.Error, 1000)
		s.Items, s.Nodes, s.Unread = max(s.Items, 0), min(max(s.Nodes, 0), report.MaxKubeNodes), 0
		out = append(out, s)
	}
	return out
}

var kubeconfigPath = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,200}$`)

func knownRuntimeSource(kind string) bool {
	return kind == report.SourceDocker || kind == report.SourceKube || kind == report.SourceContainers
}

func clipText(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}
