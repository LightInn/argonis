package kube

import (
	"context"
	"net/url"
)

// ClusterNodes : le cluster que lit le client, le nœud dont il lit les pods ("" : tout le
// cluster, dans un pod), et les noms de tous les nœuds quand son identité peut les lister, avec
// la version du kubelet de chacun (versions, par nom : « v1.33.1+k3s1 » sur k3s).
//
// Sur un nœud, seul l'administrateur d'un nœud serveur (k3s.yaml, rke2.yaml, admin.conf…) le
// peut : depuis Kubernetes 1.32, l'autorisation Node ne laisse un kubelet lire que son propre
// objet Node (relevé sur k3s v1.33.1 : « node 'essai-srv' cannot read all nodes, only its own
// Node object »). Un agent ne liste donc rien. Dans un pod (chart Helm), le compte de service
// les liste (list nodes du ClusterRole) : le cluster est lu en entier, la liste ne sert qu'à
// donner la version de k3s au geste de son cluster. Une erreur (403, chart plus ancien) rend une
// liste vide, sans avertissement.
//
// Un nœud qui laisse ses pods à l'Argonis du cluster (YieldToCluster) ne liste rien non plus : le
// cluster est lu en entier, aucun nœud n'est un angle mort.
func (c *Client) ClusterNodes(ctx context.Context) (cluster, node string, all []string, versions map[string]string) {
	cluster, node = c.ClusterName(), c.NodeName
	c.mu.Lock()
	yielded := c.yielded
	c.mu.Unlock()
	if c.KubeletIdentity || yielded {
		return cluster, node, nil, nil
	}
	ns, _ := c.nodes(ctx)
	for _, n := range ns {
		if n.Metadata.Name == "" {
			continue
		}
		all = append(all, n.Metadata.Name)
		if v := n.Status.NodeInfo.KubeletVersion; v != "" {
			if versions == nil {
				versions = map[string]string{}
			}
			versions[n.Metadata.Name] = v
		}
	}
	return cluster, node, all, versions
}

// nodeItem : un nœud, réduit à son nom, à la version de son kubelet, à son fournisseur et à ses
// adresses (exposure.go).
type nodeItem struct {
	Metadata struct{ Name string } `json:"metadata"`
	Spec     struct {
		ProviderID string `json:"providerID"`
	} `json:"spec"`
	Status struct {
		NodeInfo struct {
			KubeletVersion string `json:"kubeletVersion"`
		} `json:"nodeInfo"`
		Addresses []struct {
			Type    string `json:"type"`
			Address string `json:"address"`
		} `json:"addresses"`
	} `json:"status"`
}

// nodes lit les nœuds (100 pages au plus). La version du kubelet est dans leur statut : la liste
// réduite aux métadonnées ne la donne pas. Une erreur arrête la lecture ; complete faux : la
// liste est partielle (ou vide).
func (c *Client) nodes(ctx context.Context) (out []nodeItem, complete bool) {
	q := url.Values{"limit": {"500"}}
	for range 100 {
		var l struct {
			Items    []nodeItem `json:"items"`
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
		}
		if err := c.getAs(ctx, "/api/v1/nodes", q, "application/json", &l); err != nil {
			return out, false
		}
		out = append(out, l.Items...)
		if l.Metadata.Continue == "" {
			return out, true
		}
		q.Set("continue", l.Metadata.Continue)
	}
	return out, false
}
