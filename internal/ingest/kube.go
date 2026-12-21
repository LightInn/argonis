package ingest

import (
	"context"
	"maps"
	"regexp"
	"slices"
	"time"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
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

// yieldPods retire du rapport d'un nœud ses pods quand une autre machine lit déjà tout son
// cluster depuis un pod (store.ClusterReader) : sans cela, le chart et l'Argonis de chaque
// agent rapportent les mêmes pods, chaque faille comptée deux fois. Un nœud serveur s'en
// aperçoit lui-même (kube.Client.YieldToCluster) ; un agent non, l'identité du kubelet ne voit
// pas le pod du chart. Ses conteneurs Docker et son hôte restent.
func yieldPods(ctx context.Context, st *store.Store, node string, r *report.Report) error {
	k := cleanKube(r.Kube)
	if k == nil || k.Node == "" || !r.DockerOK {
		return nil
	}
	reader, err := st.ClusterReader(ctx, node, k.Cluster, k.Node, time.Now())
	if err != nil || reader == "" {
		return err
	}
	pod := func(c report.Container) bool {
		return c.Deploy != nil && c.Deploy.Runtime == report.RuntimeKube && (c.Deploy.Cluster == k.Cluster || c.Deploy.Cluster == "")
	}
	n := len(r.Containers)
	r.Containers = slices.DeleteFunc(slices.Clone(r.Containers), pod)
	if n == len(r.Containers) {
		return nil
	}
	used := map[string]bool{}
	for _, c := range r.Containers {
		used[c.ImageID] = true
	}
	maps.DeleteFunc(r.Images, func(id string, _ report.Inventory) bool { return !used[id] })
	if len(r.Warnings) < report.MaxWarnings {
		r.Warnings = append(r.Warnings, "pods de ce nœud non rapportés : le cluster "+k.Cluster+
			" est déjà lu en entier par Argonis dans un pod (machine "+reader+")")
	}
	return nil
}
