package kube

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

// Un cluster ECK et CloudNativePG : la ressource Elasticsearch, posée par Flux, possède le
// StatefulSet ; le Cluster CloudNativePG possède directement ses pods.
func operatorMux(t *testing.T, readable bool) *http.ServeMux {
	t.Helper()
	mux := http.NewServeMux()
	reply := func(path string, v any) {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(v) })
	}
	items := func(ms ...map[string]any) map[string]any {
		out := []map[string]any{}
		for _, m := range ms {
			out = append(out, map[string]any{"metadata": m})
		}
		return map[string]any{"items": out}
	}
	pod := func(name string, owner map[string]any, image string) map[string]any {
		return map[string]any{
			"metadata": map[string]any{"name": name, "namespace": "data", "ownerReferences": []any{owner}},
			"spec":     map[string]any{"containers": []map[string]string{{"name": "main", "image": image}}},
			"status":   map[string]any{"phase": "Running", "containerStatuses": []map[string]any{{"name": "main", "imageID": "x@sha256:" + name, "state": map[string]any{"running": map[string]any{}}}}},
		}
	}
	es := map[string]any{"apiVersion": "elasticsearch.k8s.elastic.co/v1", "kind": "Elasticsearch", "name": "logs", "controller": true}
	pg := map[string]any{"apiVersion": "postgresql.cnpg.io/v1", "kind": "Cluster", "name": "pg", "controller": true}
	reply("/api/v1/pods", map[string]any{"items": []map[string]any{
		pod("logs-es-default-0", map[string]any{"apiVersion": "apps/v1", "kind": "StatefulSet", "name": "logs-es-default", "controller": true}, "docker.elastic.co/elasticsearch/elasticsearch:8.19.5"),
		pod("pg-1", pg, "ghcr.io/cloudnative-pg/postgresql:17.2"),
	}})
	reply("/apis/apps/v1/statefulsets", items(map[string]any{"name": "logs-es-default", "namespace": "data", "ownerReferences": []any{es}}))
	reply("/apis/apps/v1/deployments", items())
	reply("/apis/apps/v1/daemonsets", items())
	reply("/apis/elasticsearch.k8s.elastic.co/v1", map[string]any{"resources": []map[string]string{{"name": "elasticsearches/status", "kind": "Elasticsearch"}, {"name": "elasticsearches", "kind": "Elasticsearch"}}})
	reply("/apis/postgresql.cnpg.io/v1", map[string]any{"resources": []map[string]string{{"name": "clusters", "kind": "Cluster"}}})
	if readable {
		reply("/apis/elasticsearch.k8s.elastic.co/v1/elasticsearches", items(map[string]any{"name": "logs", "namespace": "data", "labels": map[string]string{"kustomize.toolkit.fluxcd.io/name": "elastic", "helm.sh/chart": "eck-elasticsearch-0.15.0"}}))
	} else {
		mux.HandleFunc("/apis/elasticsearch.k8s.elastic.co/v1/elasticsearches", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
	}
	return mux
}

func TestOperatorOwnersAreFollowed(t *testing.T) {
	for _, readable := range []bool{true, false} {
		cs, err := kubeTest(t, operatorMux(t, readable)).Containers(context.Background())
		if err != nil || len(cs) != 2 {
			t.Fatalf("%v %+v", err, cs)
		}
		es, pg := cs[0].Labels, cs[1].Labels
		if es[OwnerLabel] != "Elasticsearch.elasticsearch.k8s.elastic.co/logs" || es[WorkloadLabel] != "StatefulSet/logs-es-default" {
			t.Errorf("lisible %v, Elasticsearch : %v", readable, es)
		}
		// Flux étiquette la ressource, pas le StatefulSet que l'opérateur en tire.
		if got := es["kustomize.toolkit.fluxcd.io/name"]; (got == "elastic") != readable {
			t.Errorf("lisible %v, Kustomization : %q", readable, got)
		}
		if es["helm.sh/chart"] != "" {
			t.Errorf("la version du chart n'est pas celle de l'image : %v", es)
		}
		if pg[OwnerLabel] != "Cluster.postgresql.cnpg.io/pg" || cs[1].Name != "data/pg-1" {
			t.Errorf("CloudNativePG : %s %v", cs[1].Name, pg)
		}
	}
}
