package kube

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
			m.Owners = append(m.Owners, owner{c.kind, c.name})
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
			http.Error(w, "no", 401)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"metadata": map[string]any{"name": "web-7d9f8c6b5d-abcde", "namespace": "prod", "labels": map[string]string{"app": "web"},
				"annotations":     map[string]string{OwnAnnotation: "true"},
				"ownerReferences": []map[string]string{{"kind": "ReplicaSet", "name": "web-7d9f8c6b5d"}}},
				"spec":   map[string]any{"containers": []map[string]string{{"name": "web", "image": "ghcr.io/me/web:1.2"}}},
				"status": map[string]any{"phase": "Running", "containerStatuses": []map[string]any{{"name": "web", "imageID": "ghcr.io/me/web@sha256:aaa", "state": map[string]any{"running": map[string]any{}}}}}},
			{"metadata": map[string]any{"name": "web-7d9f8c6b5d-zzzzz", "namespace": "prod", "ownerReferences": []map[string]string{{"kind": "ReplicaSet", "name": "web-7d9f8c6b5d"}}},
				"spec":   map[string]any{"containers": []map[string]string{{"name": "web", "image": "ghcr.io/me/web:1.2"}}},
				"status": map[string]any{"phase": "Running", "containerStatuses": []map[string]any{{"name": "web", "imageID": "ghcr.io/me/web@sha256:aaa"}}}},
			{"metadata": map[string]any{"name": "kube-dns-1", "namespace": "kube-system"},
				"spec":   map[string]any{"containers": []map[string]string{{"name": "dns", "image": "coredns:1"}}},
				"status": map[string]any{"phase": "Running", "containerStatuses": []map[string]any{{"name": "dns", "imageID": "coredns@sha256:bbb"}}}},
		}})
	})
	mux.HandleFunc("/api/v1/services", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"metadata": map[string]any{"namespace": "prod"}, "spec": map[string]any{"type": "LoadBalancer", "selector": map[string]string{"app": "web"},
				"ports": []map[string]any{{"port": 443, "targetPort": 8443, "protocol": "TCP"}}}},
		}})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	os.WriteFile(tok, []byte("tok\n"), 0o600)
	ca := filepath.Join(dir, "ca.crt")
	os.WriteFile(ca, []byte("-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUJx\n-----END CERTIFICATE-----\n"), 0o600)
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
