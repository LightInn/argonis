package remote

import (
	"context"
	"testing"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
)

// Issue 36 : « cette cible n'est pas exposée », depuis l'appareil : en faux positif sur le geste
// « expose » (ce que fait argonis_triage avec action), ou sur la cible ; la vue d'ensemble la
// montre, le geste sort des urgents ; retirée, il y revient.
func TestExposureDecisionAPI(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	if err := e.st.SyncTargets(ctx, "k3s1", []store.Target{{
		ID: "k3s1/pod:mongo", Kind: store.KindContainer, Name: "data/mongo", Image: "mongo:7", State: "running",
		PublicPorts: []string{"0.0.0.0:30017->27017/tcp"}, Addresses: []string{"10.10.0.11", "203.0.113.9"},
		Deploy: &report.Deploy{Runtime: report.RuntimeKube, Namespace: "data", Workload: "StatefulSet/mongo"},
	}}, ""); err != nil {
		t.Fatal(err)
	}
	tok := e.session()
	expose := func() map[string]any {
		t.Helper()
		_, plan := e.call("GET", "/api/v1/actions", tok, nil)
		for _, a := range plan["actions"].([]any) {
			if a := a.(map[string]any); a["kind"] == "expose" {
				return a
			}
		}
		t.Fatalf("pas de geste expose : %v", plan)
		return nil
	}
	a := expose()
	if a["urgent"] != true {
		t.Fatalf("geste : %v", a)
	}
	body := map[string]string{"action_id": a["id"].(string), "status": "false_positive", "note": "NAT d'Incus, aucune route depuis Internet"}
	if code, out := e.call("POST", "/api/v1/actions/decision", tok, body); code != 200 || out["decision"].(map[string]any)["status"] != "false_positive" {
		t.Fatalf("faux positif sur le geste : %d %v", code, out)
	}
	if a := expose(); a["urgent"] != false || a["decision"].(map[string]any)["status_label"] != "faux positif" {
		t.Errorf("geste décidé : %v", a)
	}
	target := func() map[string]any {
		t.Helper()
		_, sum := e.call("GET", "/api/v1/summary", tok, nil)
		for _, x := range sum["targets"].([]any) {
			if x := x.(map[string]any); x["id"] == "k3s1/pod:mongo" {
				return x
			}
		}
		t.Fatalf("cible absente : %v", sum)
		return nil
	}
	if d, _ := target()["not_exposed"].(map[string]any); d == nil || d["note"] != "NAT d'Incus, aucune route depuis Internet" || d["lapsed"] != false {
		t.Errorf("cible : %v", target())
	}

	for _, c := range []struct {
		body map[string]any
		code int
	}{
		{map[string]any{"target_id": "k3s1/pod:mongo", "exposed": false}, 400}, // sans raison
		{map[string]any{"target_id": "k3s1/pod:inconnu", "exposed": false, "note": "x"}, 404},
		{map[string]any{"exposed": false, "note": "x"}, 400},
	} {
		if code, _ := e.call("POST", "/api/v1/targets/exposure", tok, c.body); code != c.code {
			t.Errorf("%v : %d, attendu %d", c.body, code, c.code)
		}
	}
	if code, out := e.call("POST", "/api/v1/targets/exposure", tok, map[string]any{"target_id": "k3s1/pod:mongo", "exposed": true}); code != 200 || out["not_exposed"] != nil {
		t.Fatalf("retrait : %d %v", code, out)
	}
	if a := expose(); a["urgent"] != true || a["decision"] != nil {
		t.Errorf("après retrait : %v", a)
	}
	if code, out := e.call("POST", "/api/v1/targets/exposure", tok, map[string]any{"target_id": "k3s1/pod:mongo", "exposed": false, "note": "pont privé"}); code != 200 || out["not_exposed"].(map[string]any)["note"] != "pont privé" {
		t.Fatalf("sur la cible : %d %v", code, out)
	}
	if a := expose(); a["urgent"] != false {
		t.Errorf("décidée sur la cible : %v", a)
	}
}

// QA 10 : pod publié sur des adresses privées, sans cible hôte pour son nœud (le chart seul) :
// le bonus reste, mais le constat dit que son exposition n'est qu'à vérifier, et sa raison
// « exposed » est une hypothèse.
func TestExposureUnsureAPI(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	if err := e.st.ReplacePackages(ctx, "image:mongo", []store.Pkg{{Ecosystem: "Debian:12", Name: "libssl3", Version: "3.0.11-1"}}, ""); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SyncTargets(ctx, "prod", []store.Target{{
		ID: "prod/pod:mongo", Kind: store.KindContainer, Name: "data/mongo", Image: "mongo:7", Source: "image:mongo", State: "running", Own: true,
		PublicPorts: []string{"0.0.0.0:30017->27017/tcp"}, Addresses: []string{"172.31.5.10"},
		Deploy: &report.Deploy{Runtime: report.RuntimeKube, Namespace: "data", Workload: "StatefulSet/mongo"},
	}}, ""); err != nil {
		t.Fatal(err)
	}
	if err := e.st.UpsertVuln(ctx, store.Vuln{ID: "SSL-1", Severity: "HIGH", Score: 7.5}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Debian:12", Name: "libssl3", Version: "3.0.11-1"}, []store.PkgVuln{{VulnID: "SSL-1", Fixed: "3.0.15-1"}}); err != nil {
		t.Fatal(err)
	}
	_, out := e.call("GET", "/api/v1/findings", e.session(), nil)
	fs, _ := out["findings"].([]any)
	if len(fs) != 1 {
		t.Fatalf("constats : %v", out)
	}
	f := fs[0].(map[string]any)
	if f["exposed"] != true || f["exposure_unsure"] != true {
		t.Errorf("exposed %v, exposure_unsure %v", f["exposed"], f["exposure_unsure"])
	}
	assumed := false
	for _, r := range f["relevance_reasons"].([]any) {
		if r := r.(map[string]any); r["code"] == "exposed" {
			assumed = r["basis"] == "assumed"
		}
	}
	if !assumed {
		t.Errorf("raison exposed : %v", f["relevance_reasons"])
	}
}
