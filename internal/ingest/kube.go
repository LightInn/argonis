package ingest

import (
	"regexp"

	"github.com/LightInn/argonis/internal/report"
)

// Nom d'un nœud Kubernetes (sous-domaine DNS, RFC 1123).
var kubeNodeName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)

// Version d'un kubelet (« v1.33.1+k3s1 », « v1.31.4-eks-… »).
var kubeletVersion = regexp.MustCompile(`^v?\d+\.\d+\.\d+[-+.a-zA-Z0-9]{0,64}$`)

// cleanKube : le cluster que lit la machine, tel qu'un secondaire l'envoie. Les noms finissent
// dans la vue de flotte et dans un geste : un nom de nœud qui n'en est pas un est écarté, une
// liste trop longue aussi, un cluster sans nom ne compte pas.
func cleanKube(k *report.KubeCluster) *report.KubeCluster {
	if k == nil {
		return nil
	}
	cl := clipDeploy(&report.Deploy{Cluster: k.Cluster}).Cluster
	if cl == "" || (k.Node != "" && !kubeNodeName.MatchString(k.Node)) {
		return nil
	}
	out := &report.KubeCluster{Cluster: cl, Node: k.Node}
	if len(k.Nodes) > report.MaxKubeNodes {
		return out
	}
	for _, n := range k.Nodes {
		if !kubeNodeName.MatchString(n) {
			continue
		}
		out.Nodes = append(out.Nodes, n)
		if v := k.Versions[n]; kubeletVersion.MatchString(v) {
			if out.Versions == nil {
				out.Versions = map[string]string{}
			}
			out.Versions[n] = v
		}
	}
	return out
}
