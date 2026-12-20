package remote

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
)

// Le cluster d'un pod paraît dans l'API (champs additifs, absents hors Kubernetes).
func TestClusterFields(t *testing.T) {
	pod := store.TargetSummary{Target: store.Target{
		ID: "n1/container:prod/api", Kind: store.KindContainer, Name: "prod/api",
		Deploy: &report.Deploy{Runtime: report.RuntimeKube, Cluster: "prod-eu", Namespace: "prod"},
	}}
	if got := targetOf(pod).Cluster; got != "prod-eu" {
		t.Fatalf("cluster de la cible : %q", got)
	}
	fs := FindingsOf([]store.Finding{{FindingTarget: &store.FindingTarget{TargetID: pod.ID, Deploy: pod.Deploy}, FindingVuln: &store.FindingVuln{}, FindingPackage: &store.FindingPackage{}}})
	if fs[0].Cluster != "prod-eu" {
		t.Fatalf("cluster du constat : %q", fs[0].Cluster)
	}
	host := targetOf(store.TargetSummary{Target: store.Target{ID: "n1/host", Kind: store.KindHost}})
	b, _ := json.Marshal(host)
	if strings.Contains(string(b), `"cluster"`) {
		t.Fatalf("cluster hors Kubernetes : %s", b)
	}
}
