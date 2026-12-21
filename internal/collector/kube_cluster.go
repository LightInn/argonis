package collector

import (
	"context"

	"github.com/LightInn/argonis/internal/report"
)

// clusterLister : un moteur qui lit les pods d'un cluster Kubernetes (kube.Client).
type clusterLister interface {
	ClusterNodes(ctx context.Context) (cluster, node string, all []string, versions map[string]string)
}

// kubeCluster : le cluster dont le moteur lit les pods, pour que le principal nomme les nœuds
// qui n'ont pas d'Argonis (leurs pods ne sont vus par personne). nil : pas de Kubernetes.
func kubeCluster(ctx context.Context, rt Runtime) *report.KubeCluster {
	l, ok := rt.(clusterLister)
	if rs, many := rt.(*Runtimes); many {
		for _, p := range rs.Parts {
			if l, ok = p.(clusterLister); ok {
				break
			}
		}
	}
	if !ok {
		return nil
	}
	cluster, node, all, versions := l.ClusterNodes(ctx)
	return &report.KubeCluster{Cluster: cluster, Node: node, Nodes: all, Versions: versions}
}
