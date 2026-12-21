package kube

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

// Dans un pod (chart), le compte de service liste les nœuds : leur version de kubelet donne au
// geste de k3s la version du cluster, même sans Argonis sur les nœuds. Sans le droit (chart plus
// ancien), la liste est vide et rien n'est signalé.
func TestClusterNodesInCluster(t *testing.T) {
	allowed := true
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/nodes", func(w http.ResponseWriter, _ *http.Request) {
		if !allowed {
			http.Error(w, `{"kind":"Status","reason":"Forbidden"}`, http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"metadata": map[string]string{"name": "prod-srv"}, "status": map[string]any{"nodeInfo": map[string]string{"kubeletVersion": "v1.35.0+k3s1"}}},
			{"metadata": map[string]string{"name": "prod-agent"}, "status": map[string]any{"nodeInfo": map[string]string{"kubeletVersion": "v1.34.6+k3s1"}}},
		}})
	})
	c := kubeTest(t, mux)
	c.Cluster = "prod"
	ctx := context.Background()
	cluster, node, all, versions := c.ClusterNodes(ctx)
	if cluster != "prod" || node != "" || len(all) != 2 || versions["prod-agent"] != "v1.34.6+k3s1" {
		t.Fatalf("pod du chart : %q %q %v %v", cluster, node, all, versions)
	}
	allowed = false
	if _, _, all, versions := c.ClusterNodes(ctx); all != nil || versions != nil || len(c.Warnings()) != 0 {
		t.Fatalf("sans le droit : %v %v %v", all, versions, c.Warnings())
	}
}
