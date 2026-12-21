package kube

import "context"

// ClusterNodes : le cluster que lit le client, le nœud dont il lit les pods ("" : tout le
// cluster, dans un pod), et les noms de tous les nœuds quand son identité peut les lister.
//
// Seul l'administrateur d'un nœud serveur (k3s.yaml, rke2.yaml, admin.conf…) le peut : depuis
// Kubernetes 1.32, l'autorisation Node ne laisse un kubelet lire que son propre objet Node
// (relevé sur k3s v1.33.1 : « node 'essai-srv' cannot read all nodes, only its own Node
// object »). Un agent ne liste donc rien, et le chart Helm n'en a pas besoin : il lit les pods
// de tous les nœuds. Une erreur (403) rend une liste vide, sans avertissement.
func (c *Client) ClusterNodes(ctx context.Context) (cluster, node string, all []string) {
	cluster, node = c.ClusterName(), c.NodeName
	if node == "" || c.KubeletIdentity {
		return cluster, node, nil
	}
	for _, m := range c.workloads(ctx, "/api/v1/nodes") {
		if m.Name != "" {
			all = append(all, m.Name)
		}
	}
	return cluster, node, all
}
