package kube

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkloadNames(t *testing.T) {
	cases := []struct {
		kind, name, want string
	}{
		{"ReplicaSet", "web-7d9f8c6b5d", "web"},
		{"StatefulSet", "db", "db"},
		{"Job", "backup-28591234", "backup"},
		{"", "standalone", "standalone"},
	}
	for _, c := range cases {
		m := meta{Name: "pod-xyz"}
		if c.kind == "" {
			m.Name = c.name
		} else {
			m.Owners = append(m.Owners, owner{Kind: c.kind, Name: c.name})
		}
		if got := workload(m); got != c.want {
			t.Errorf("%s %s : %q, attendu %q", c.kind, c.name, got, c.want)
		}
	}
	if d := digestOf("docker.io/library/nginx@sha256:abc123"); d != "sha256:abc123" {
		t.Fatalf("digestOf = %q", d)
	}
	if r := pullRef("docker-pullable://ghcr.io/me/web@sha256:abc", "ghcr.io/me/web:1.2"); r != "ghcr.io/me/web@sha256:abc" {
		t.Fatalf("pullRef = %q", r)
	}
}

func TestContainers(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/pods", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{
				"metadata": map[string]any{
					"name": "web-7d9f8c6b5d-abcde", "namespace": "prod", "labels": map[string]string{"app": "web"},
					"annotations":     map[string]string{OwnAnnotation: "true"},
					"ownerReferences": []map[string]string{{"kind": "ReplicaSet", "name": "web-7d9f8c6b5d"}},
				},
				"spec":   map[string]any{"containers": []map[string]string{{"name": "web", "image": "ghcr.io/me/web:1.2"}}},
				"status": map[string]any{"phase": "Running", "containerStatuses": []map[string]any{{"name": "web", "imageID": "ghcr.io/me/web@sha256:aaa", "state": map[string]any{"running": map[string]any{}}}}},
			},
			{
				"metadata": map[string]any{"name": "web-7d9f8c6b5d-zzzzz", "namespace": "prod", "ownerReferences": []map[string]string{{"kind": "ReplicaSet", "name": "web-7d9f8c6b5d"}}},
				"spec":     map[string]any{"containers": []map[string]string{{"name": "web", "image": "ghcr.io/me/web:1.2"}}},
				"status":   map[string]any{"phase": "Running", "containerStatuses": []map[string]any{{"name": "web", "imageID": "ghcr.io/me/web@sha256:aaa"}}},
			},
			{
				"metadata": map[string]any{"name": "kube-dns-1", "namespace": "kube-system"},
				"spec":     map[string]any{"containers": []map[string]string{{"name": "dns", "image": "coredns:1"}}},
				"status":   map[string]any{"phase": "Running", "containerStatuses": []map[string]any{{"name": "dns", "imageID": "coredns@sha256:bbb"}}},
			},
		}})
	})
	mux.HandleFunc("/api/v1/services", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"metadata": map[string]any{"namespace": "prod"}, "spec": map[string]any{
				"type": "LoadBalancer", "selector": map[string]string{"app": "web"},
				"ports": []map[string]any{{"port": 443, "targetPort": 8443, "protocol": "TCP"}},
			}},
		}})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(ca, []byte("-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUJx\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARGONIS_KUBE_API", srv.URL)
	t.Setenv("ARGONIS_KUBE_TOKEN_FILE", tok)
	t.Setenv("ARGONIS_KUBE_CA_FILE", ca)
	c, err := InCluster()
	if err != nil {
		t.Fatal(err)
	}
	c.http = srv.Client()
	c.IgnoreNamespaces = []string{"kube-system"}
	cs, err := c.Containers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 1 {
		t.Fatalf("un seul conteneur attendu (réplicas fusionnés, kube-system ignoré) : %+v", cs)
	}
	got := cs[0]
	if got.Name != "prod/web" || got.ImageID != "sha256:aaa" || !got.Own || got.State != "running" ||
		len(got.PublicPorts) != 1 || got.PublicPorts[0] != "0.0.0.0:443->8443/tcp" {
		t.Fatalf("conteneur : %+v", got)
	}
}

// kubeTest démarre un faux serveur Kubernetes et rend un client prêt à lire ses pods.
func kubeTest(t *testing.T, mux *http.ServeMux) *Client {
	t.Helper()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(ca, []byte("-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUJx\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARGONIS_KUBE_API", srv.URL)
	t.Setenv("ARGONIS_KUBE_TOKEN_FILE", tok)
	t.Setenv("ARGONIS_KUBE_CA_FILE", ca)
	c, err := InCluster()
	if err != nil {
		t.Fatal(err)
	}
	c.http = srv.Client()
	return c
}

// Le pod d'Infisical ne porte aucun label Flux : ils sont sur le Deployment que Flux a créé.
func infisicalMux(deployments http.HandlerFunc) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/pods", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{
				"metadata": map[string]any{
					"name": "infisical-infisical-standalone-infisical-6c9d5b7f4-abcde", "namespace": "infisical",
					"labels":          map[string]string{"app.kubernetes.io/name": "infisical", "helm.sh/chart": "pod-chart-9.9.9"},
					"ownerReferences": []map[string]string{{"kind": "ReplicaSet", "name": "infisical-infisical-standalone-infisical-6c9d5b7f4"}},
				},
				"spec":   map[string]any{"containers": []map[string]string{{"name": "infisical", "image": "infisical/infisical:v0.167.23"}}},
				"status": map[string]any{"phase": "Running", "containerStatuses": []map[string]any{{"name": "infisical", "imageID": "infisical/infisical@sha256:aaa", "state": map[string]any{"running": map[string]any{}}}}},
			},
		}})
	})
	mux.HandleFunc("/apis/apps/v1/deployments", deployments)
	for _, p := range []string{"/apis/apps/v1/statefulsets", "/apis/apps/v1/daemonsets"} {
		mux.HandleFunc(p, func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}})
		})
	}
	return mux
}

func TestContainersMergeWorkloadLabels(t *testing.T) {
	var accept string
	c := kubeTest(t, infisicalMux(func(w http.ResponseWriter, r *http.Request) {
		accept = r.Header.Get("Accept")
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"metadata": map[string]any{"name": "infisical-infisical-standalone-infisical", "namespace": "infisical", "labels": map[string]string{
				"helm.toolkit.fluxcd.io/name": "infisical", "helm.toolkit.fluxcd.io/namespace": "infisical",
				"helm.sh/chart": "infisical-standalone-1.12.13", "app.kubernetes.io/managed-by": "Helm",
			}}},
			{"metadata": map[string]any{"name": "autre", "namespace": "infisical", "labels": map[string]string{"helm.toolkit.fluxcd.io/name": "pas-moi"}}},
		}})
	}))
	cs, err := c.Containers(context.Background())
	if err != nil || len(cs) != 1 {
		t.Fatalf("%v %+v", err, cs)
	}
	// Les métadonnées seules : la spécification (variables d'environnement) ne transite pas.
	if !strings.HasPrefix(accept, "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1") {
		t.Errorf("Accept = %q", accept)
	}
	l := cs[0].Labels
	if l["helm.toolkit.fluxcd.io/name"] != "infisical" || l["helm.toolkit.fluxcd.io/namespace"] != "infisical" || l["app.kubernetes.io/managed-by"] != "Helm" {
		t.Errorf("labels Flux de la charge de travail : %v", l)
	}
	if l["helm.sh/chart"] != "pod-chart-9.9.9" {
		t.Errorf("le label du pod prévaut : %v", l)
	}
	if l[WorkloadLabel] != "Deployment/infisical-infisical-standalone-infisical" {
		t.Errorf("workload : %v", l)
	}
}

func TestWorkloadListForbiddenIsHarmless(t *testing.T) {
	c := kubeTest(t, infisicalMux(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"message":"forbidden"}`, http.StatusForbidden)
	}))
	cs, err := c.Containers(context.Background())
	if err != nil || len(cs) != 1 {
		t.Fatalf("sans droit sur les Deployments, rien ne change : %v %+v", err, cs)
	}
	if _, ok := cs[0].Labels["helm.toolkit.fluxcd.io/name"]; ok {
		t.Errorf("aucun label Flux inventé : %v", cs[0].Labels)
	}
}
