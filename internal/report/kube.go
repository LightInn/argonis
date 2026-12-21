package report

// KubeCluster : ce que la machine sait du cluster Kubernetes dont elle lit les pods.
type KubeCluster struct {
	Cluster string `json:"cluster"`
	// Node : le nœud dont elle lit les pods ("" : elle les lit tous, Argonis dans un pod).
	Node string `json:"node,omitempty"`
	// Nodes : tous les nœuds du cluster, quand son identité peut les lister (nœud serveur).
	Nodes []string `json:"nodes,omitempty"`
	// Versions : la version du kubelet de chacun de ces nœuds, par nom (« v1.33.1+k3s1 ») : le
	// geste de k3s nomme ainsi les nœuds qui n'envoient pas leur inventaire.
	Versions map[string]string `json:"versions,omitempty"`
}

// MaxKubeNodes : au-delà, la liste des nœuds d'un rapport est ignorée.
const MaxKubeNodes = 5000
