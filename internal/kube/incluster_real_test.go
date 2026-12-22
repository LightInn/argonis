package kube

import (
	"context"
	"os"
	"strings"
	"testing"
)

// TestInClusterRBACReal : le client du chart Helm, avec le compte de service et le rôle du
// chart, contre un vrai cluster (docs/conception/essais-kubernetes.md). Lancé seulement si
// ARGONIS_TEST_INCLUSTER=1, avec ARGONIS_KUBE_API, ARGONIS_KUBE_TOKEN_FILE et
// ARGONIS_KUBE_CA_FILE réglés comme dans le pod.
func TestInClusterRBACReal(t *testing.T) {
	if os.Getenv("ARGONIS_TEST_INCLUSTER") != "1" {
		t.Skip("ARGONIS_TEST_INCLUSTER=1 : essai contre un vrai cluster")
	}
	ctx := context.Background()
	c, err := InCluster()
	if err != nil {
		t.Fatal(err)
	}
	c.IgnoreNamespaces = []string{"kube-system", "argonis"}
	// Chaque lecture du collecteur est permise par le rôle…
	allowed := []string{
		"/api/v1/pods", "/api/v1/services", "/apis/networking.k8s.io/v1/ingresses",
		"/apis/apps/v1/deployments", "/apis/apps/v1/statefulsets", "/apis/apps/v1/daemonsets",
	}
	for _, p := range allowed {
		var out struct{}
		if err := c.getJSON(ctx, p, nil, &out); err != nil {
			t.Errorf("%s : %v", p, err)
		}
	}
	// (la Gateway API et Traefik, quand le cluster les a : leur liste est permise aussi)
	for _, g := range []string{gatewayGroup, traefikGroup} {
		if a, ok := c.apiGroup(ctx, g); ok {
			for _, r := range []string{"gateways", "httproutes", "grpcroutes", "tlsroutes", "tcproutes", "referencegrants", "ingressroutes"} {
				_, _ = list[struct{}](ctx, a, r)
			}
			if len(a.denied) > 0 {
				t.Errorf("%s : %v refusées", g, a.denied)
			}
		}
	}
	// …et rien de plus.
	for _, p := range []string{"/api/v1/nodes", "/api/v1/namespaces/boutique/secrets", "/api/v1/namespaces/boutique/pods/x", "/api/v1/configmaps"} {
		var out struct{}
		if err := c.getJSON(ctx, p, nil, &out); err == nil || !strings.Contains(err.Error(), "403") {
			t.Errorf("%s devrait être refusé : %v", p, err)
		}
	}
	cs, err := c.Containers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range cs {
		t.Logf("%s %s %s runtimes=%d ports=%v projet=%s charge=%s cluster=%s", x.Name, x.Image, x.State, len(x.RuntimeIDs),
			x.PublicPorts, x.Labels["argonis.io/project"], x.Labels[WorkloadLabel], x.Labels[ClusterLabel])
	}
	if len(cs) == 0 {
		t.Fatal("aucune cible")
	}
	// Procédure : le Job « migration » est terminé, le CronJob « sauvegarde » entre deux
	// exécutions.
	for _, x := range cs {
		switch x.Name {
		case "boutique/migration":
			t.Errorf("un Job terminé ne fait pas de cible : %+v", x)
		case "boutique/sauvegarde":
			if x.State != StateScheduled || len(x.RuntimeIDs) != 0 || x.Labels[WorkloadLabel] != "CronJob/sauvegarde" {
				t.Errorf("CronJob entre deux exécutions : %+v", x)
			}
		}
	}
}
