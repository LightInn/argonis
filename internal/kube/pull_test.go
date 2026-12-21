package kube

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

// Un pod qui cite un imagePullSecret, et un autre dont le nœud n'arrive pas à tirer l'image.
// Le premier porte le nom de son secret (le geste d'une image refusée le nomme) ; le second, qui
// n'a rien à analyser, est dit par un avertissement au lieu d'être tu. Le secret, refusé au
// premier tour puis permis (rbac.pullSecrets), est relu au tour suivant, sans relancer Argonis.
func TestPullSecretsAndUnpulled(t *testing.T) {
	var allowed atomic.Bool
	reads := 0
	mux := http.NewServeMux()
	for _, p := range []string{"/apis/apps/v1/deployments", "/apis/apps/v1/statefulsets", "/apis/apps/v1/daemonsets"} {
		mux.HandleFunc(p, func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}})
		})
	}
	mux.HandleFunc("/api/v1/pods", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{
				"metadata": map[string]any{"name": "api-7d9-abcde", "namespace": "boutique", "ownerReferences": []map[string]string{{"kind": "ReplicaSet", "name": "api-7d9"}}},
				"spec":     map[string]any{"containers": []map[string]string{{"name": "api", "image": "10.0.0.5:5000/boutique/api:1"}}, "imagePullSecrets": []map[string]string{{"name": "regcred"}}},
				"status":   map[string]any{"phase": "Running", "containerStatuses": []map[string]any{{"name": "api", "imageID": "10.0.0.5:5000/boutique/api@sha256:aaa", "state": map[string]any{"running": map[string]any{}}}}},
			},
			{
				"metadata": map[string]any{"name": "web-5f6-fghij", "namespace": "boutique", "ownerReferences": []map[string]string{{"kind": "ReplicaSet", "name": "web-5f6"}}},
				"spec":     map[string]any{"containers": []map[string]string{{"name": "web", "image": "10.0.0.5:5000/boutique/web:1"}}},
				"status":   map[string]any{"phase": "Pending", "containerStatuses": []map[string]any{{"name": "web", "imageID": "", "state": map[string]any{"waiting": map[string]any{"reason": "ImagePullBackOff"}}}}},
			},
		}})
	})
	mux.HandleFunc("/api/v1/namespaces/boutique/secrets/regcred", func(w http.ResponseWriter, _ *http.Request) {
		reads++
		if !allowed.Load() {
			http.Error(w, `{"message":"forbidden"}`, http.StatusForbidden)
			return
		}
		cfg := base64.StdEncoding.EncodeToString([]byte(`{"auths":{"10.0.0.5:5000":{"username":"lecteur","password":"x"}}}`))
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{".dockerconfigjson": cfg}})
	})
	c := kubeTest(t, mux)
	ctx := context.Background()
	cs, err := c.Containers(ctx)
	if err != nil || len(cs) != 1 {
		t.Fatalf("le pod sans image tirée n'est pas une cible : %v %+v", err, cs)
	}
	if cs[0].Labels[PullSecretsLabel] != "regcred" {
		t.Errorf("secret du pod : %v", cs[0].Labels)
	}
	if w := strings.Join(c.Warnings(), "\n"); !strings.Contains(w, "boutique/web-5f6 : image 10.0.0.5:5000/boutique/web:1 non tirée par le nœud (ImagePullBackOff)") || strings.Count(w, "non tirée") != 1 {
		t.Errorf("avertissement : %q", w)
	}
	if c.pullSecret(ctx, "boutique", "regcred") != nil {
		t.Fatal("secret refusé : rien à lire")
	}

	allowed.Store(true)
	if _, err := c.Containers(ctx); err != nil {
		t.Fatal(err)
	}
	if c.pullSecret(ctx, "boutique", "regcred") == nil {
		t.Errorf("droit accordé depuis : le secret est relu au tour suivant (%d lectures)", reads)
	}
}

// Une release posée par un objet HelmChart de k3s : seul le Job helm-install-<nom> du contrôleur
// le dit. Le pod de la release porte l'objet (« espace/nom ») ; une autre release, non.
func TestHelmChartRelease(t *testing.T) {
	var selector string
	mux := infisicalMux(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"metadata": map[string]any{
				"name": "infisical-infisical-standalone-infisical", "namespace": "infisical",
				"labels": map[string]string{"app.kubernetes.io/managed-by": "Helm"}, "annotations": map[string]string{"meta.helm.sh/release-name": "infisical"},
			}},
		}})
	})
	mux.HandleFunc("/apis/batch/v1/jobs", func(w http.ResponseWriter, r *http.Request) {
		selector = r.URL.Query().Get("labelSelector")
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"metadata": map[string]any{"name": "helm-install-infisical", "namespace": "kube-system", "labels": map[string]string{"helmcharts.helm.cattle.io/chart": "infisical"}}},
			{"metadata": map[string]any{"name": "helm-install-traefik", "namespace": "kube-system", "labels": map[string]string{"helmcharts.helm.cattle.io/chart": "traefik"}}},
		}})
	})
	c := kubeTest(t, mux)
	cs, err := c.Containers(context.Background())
	if err != nil || len(cs) != 1 {
		t.Fatalf("%v %+v", err, cs)
	}
	if selector != "helmcharts.helm.cattle.io/chart" {
		t.Errorf("seuls les Jobs du contrôleur Helm sont lus : %q", selector)
	}
	if cs[0].Labels[HelmChartLabel] != "kube-system/infisical" {
		t.Errorf("objet HelmChart : %v", cs[0].Labels)
	}
}
