package report

// KubeCluster : ce que la machine sait du cluster Kubernetes dont elle lit les pods.
type KubeCluster struct {
	Cluster string `json:"cluster"`
	// Node : le nœud dont elle lit les pods ("" : elle les lit tous, Argonis dans un pod).
	Node string `json:"node,omitempty"`
	// Nodes : tous les nœuds du cluster, quand son identité peut les lister (nœud serveur).
	Nodes []string `json:"nodes,omitempty"`
}

// MaxKubeNodes : au-delà, la liste des nœuds d'un rapport est ignorée.
const MaxKubeNodes = 5000
