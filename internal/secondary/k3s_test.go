package secondary

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/LightInn/argonis/internal/collector"
	"github.com/LightInn/argonis/internal/ingest"
	"github.com/LightInn/argonis/internal/kube"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
)

// fakeExport tient lieu du `k3s ctr` du nœud.
type fakeExport struct{ refs []string }

func (f *fakeExport) Export(_ context.Context, ref, _, path string) error {
	f.refs = append(f.refs, ref)
	return os.WriteFile(path, nil, 0o600)
}

// Un secondaire installé sur un nœud k3s, avec Docker à côté : ses pods arrivent au
// principal avec projet, charge de travail, exposition et origine.
func TestSecondaryOnK3sNodeSendsPods(t *testing.T) {
	ctx := context.Background()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/pods", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("fieldSelector") != "spec.nodeName=vps2" {
			http.Error(w, "filtre par nœud attendu", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{{
			"metadata": map[string]any{
				"name": "api-6f7d8-x1y2z", "namespace": "boutique", "labels": map[string]string{"app": "api"},
				"ownerReferences": []map[string]string{{"kind": "ReplicaSet", "name": "api-6f7d8"}},
			},
			"spec": map[string]any{"containers": []map[string]string{{"name": "api", "image": "registry.example.com/moi/api:3"}}},
			"status": map[string]any{"phase": "Running", "containerStatuses": []map[string]any{
				{"name": "api", "imageID": "registry.example.com/moi/api@sha256:abc", "state": map[string]any{"running": map[string]any{}}},
			}},
		}}})
	})
	mux.HandleFunc("/api/v1/services", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{{
			"metadata": map[string]any{"namespace": "boutique", "name": "api"},
			"spec":     map[string]any{"type": "NodePort", "selector": map[string]string{"app": "api"}, "ports": []map[string]any{{"port": 80, "nodePort": 30080, "targetPort": 8080}}},
		}}})
	})
	api := httptest.NewTLSServer(mux)
	defer api.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw})
	kc, err := kube.WithClientCert(api.URL, ca, nil, nil, "tok", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	exp := &fakeExport{}
	kc.NodeName, kc.Local, kc.Cluster = "vps2", exp, "prod-eu"

	p := startPrimary(t)
	var hostScans atomic.Int32
	a := newAgent(t, p, 1, &hostScans, npm)
	a.Runtime = &collector.Runtimes{Parts: []collector.Runtime{fakeRuntime{1}, kc}}
	if err := a.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(exp.refs) != 1 || exp.refs[0] != "registry.example.com/moi/api@sha256:abc" {
		t.Fatalf("image du pod exportée par containerd : %v", exp.refs)
	}
	pod, err := p.st.TargetSummary(ctx, ingest.TargetID("vps2", store.KindContainer, "boutique/api"))
	if err != nil {
		t.Fatal(err)
	}
	d := pod.Deploy
	if d == nil || d.Runtime != report.RuntimeKube || d.Namespace != "boutique" || d.Workload != "Deployment/api" || d.Container != "api" || d.Cluster != "prod-eu" {
		t.Fatalf("déploiement du pod : %+v", d)
	}
	if pod.Project != "boutique" || pod.Origin != store.OriginOwn || pod.Packages != 1 ||
		!slices.Contains(pod.PublicPorts, "0.0.0.0:30080->8080/tcp") {
		t.Fatalf("cible du pod : %+v", pod)
	}
	if _, err := p.st.TargetSummary(ctx, ingest.TargetID("vps2", store.KindContainer, "app0")); err != nil {
		t.Fatalf("le conteneur Docker doit rester à côté des pods : %v", err)
	}
}
