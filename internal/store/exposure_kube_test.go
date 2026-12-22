package store

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/services"
)

// kubeExposeSeed : un nœud k3s dans une VM sur un pont privé (sa cible hôte dit son adresse, et
// son cloud), une base MongoDB publiée par un Service NodePort et vulnérable ; addrs : les
// adresses par lesquelles le Service la publie (nœuds, répartiteur), telles que le connecteur
// Kubernetes les a lues.
func kubeExposeSeed(t *testing.T, addrs, ports []string, cloud string) *Store {
	t.Helper()
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:mongo", []Pkg{{Ecosystem: "Debian:12", Name: "libssl3", Version: "3.0.11-1"}}, ""))
	must(t, st.SyncTargets(ctx, "k3s1", []Target{
		{ID: "k3s1/host", Kind: KindHost, Name: "k3s1", Source: "host:k3s1", Cloud: cloud, Addresses: []string{"10.10.0.11"}},
		{
			ID: "k3s1/pod:mongo", Kind: KindContainer, Name: "data/mongo", Image: "mongo:7", Source: "image:mongo", State: "running", Own: true,
			PublicPorts: ports, Addresses: addrs,
			Deploy: &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerHelm, Namespace: "data", Workload: "StatefulSet/mongo"},
		},
	}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "SSL-1", Severity: "HIGH", Score: 7.5}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "libssl3", "3.0.11-1"}, []PkgVuln{{VulnID: "SSL-1", Fixed: "3.0.15-1"}}))
	return st
}

// kubeExposeState : le geste « expose » de la base (nil : aucun) et le constat SSL-1.
func kubeExposeState(t *testing.T, st *Store, target string) (*Action, Finding) {
	t.Helper()
	ctx := context.Background()
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	var act *Action
	for i, a := range plan.Actions {
		if a.Kind == ActExpose && a.Targets[0].ID == target {
			act = &plan.Actions[i]
		}
	}
	fs, err := st.Findings(ctx, FindingFilter{TargetID: target})
	must(t, err)
	for _, f := range fs {
		if f.VulnID == "SSL-1" {
			return act, f
		}
	}
	t.Fatalf("SSL-1 absent de %s", target)
	return nil, Finding{}
}

func hasReason(f Finding, code string) bool {
	return slices.ContainsFunc(f.Reasons, func(r relevance.Reason) bool { return r.Code == code })
}

// reasonOf : la raison du code donné (vide : absente).
func reasonOf(f Finding, code string) relevance.Reason {
	for _, r := range f.Reasons {
		if r.Code == code {
			return r
		}
	}
	return relevance.Reason{}
}

// remedyOf : le détail de l'option de remédiation du type donné.
func remedyOf(f Finding, kind string) string {
	for _, r := range f.Remedies("") {
		if r.Kind == kind {
			return r.Detail
		}
	}
	return ""
}

// Issue 36 : un NodePort n'est ouvert sur Internet que si une adresse qui le publie est publique.
// Adresses toutes privées, ULA, CGNAT : « Vérifier », pas urgent, sans bonus ni raison
// « exposed », et le geste nomme les adresses lues.
func TestKubeNodePortPrivateNodes(t *testing.T) {
	ports := []string{"0.0.0.0:30017->27017/tcp"}
	st := kubeExposeSeed(t, []string{"10.10.0.11", "100.64.3.2", "fd42:abcd::11"}, ports, "")
	a, f := kubeExposeState(t, st, "k3s1/pod:mongo")
	if a == nil || !a.ToCheck || a.Urgent || a.Priority >= 70 || !strings.HasPrefix(a.Title, "Vérifier si MongoDB") {
		t.Fatalf("geste : %+v", a)
	}
	if a.Service == nil || a.Service.Reach != ReachCheck {
		t.Errorf("joignabilité : %+v", a.Service)
	}
	steps := strings.Join(a.Steps, " | ")
	for _, w := range []string{"10.10.0.11, 100.64.3.2, fd42:abcd::11", "nœuds", "Service NodePort"} {
		if !strings.Contains(steps, w) {
			t.Errorf("%q absent : %s", w, steps)
		}
	}
	if f.Exposed || f.Priority != 30 || hasReason(f, "exposed") {
		t.Errorf("constat : exposé %v, priorité %d, raisons %v", f.Exposed, f.Priority, f.Reasons)
	}
	ts, err := st.TargetSummary(context.Background(), "k3s1/pod:mongo")
	must(t, err)
	if ts.Exposure != ExposurePrivatePod || !strings.Contains(ExposureLabel(ts.Exposure), "à vérifier") {
		t.Errorf("exposition de la cible : %q", ts.Exposure)
	}

	// Une adresse publique parmi celles qui le publient : ouvert sur Internet, urgent, bonus.
	st = kubeExposeSeed(t, []string{"10.10.0.11", "203.0.113.9"}, ports, "")
	if a, f := kubeExposeState(t, st, "k3s1/pod:mongo"); a == nil || a.ToCheck || !a.Urgent || !f.Exposed || f.Priority != 40 || !hasReason(f, "exposed") {
		t.Errorf("adresse publique : geste %+v, exposé %v, priorité %d", a, f.Exposed, f.Priority)
	} else if r := reasonOf(f, "exposed"); f.ExposureUnsure || r.Basis != relevance.Detected {
		t.Errorf("adresse publique : à vérifier %v, raison %+v", f.ExposureUnsure, r)
	}
	// Adresses inconnues (identité qui ne lit pas les nœuds, secondaire plus ancien) : la règle
	// d'avant, celle des ports publiés sur une machine privée (« Vérifier », bonus gardé).
	st = kubeExposeSeed(t, nil, ports, "")
	if a, f := kubeExposeState(t, st, "k3s1/pod:mongo"); a == nil || !a.ToCheck || !f.Exposed || !f.ExposureUnsure || reasonOf(f, "exposed").Basis != relevance.Assumed {
		t.Errorf("adresses inconnues : geste %+v, exposé %v, à vérifier %v", a, f.Exposed, f.ExposureUnsure)
	}
	// Cloud à NAT 1:1 : l'adresse publique n'est pas sur les nœuds, rien n'est rétrogradé.
	st = kubeExposeSeed(t, []string{"172.31.5.10"}, ports, services.CloudAWS)
	if a, f := kubeExposeState(t, st, "k3s1/pod:mongo"); a == nil || a.ToCheck || !f.Exposed {
		t.Errorf("cloud : geste %+v, exposé %v", a, f.Exposed)
	}
	// Une Ingress la publie aussi : son contrôleur peut être joignable, l'exposition reste.
	st = kubeExposeSeed(t, []string{"10.10.0.11"}, append(ports, "0.0.0.0:443->mongo.example.org (Ingress mongo-ui)"), "")
	if _, f := kubeExposeState(t, st, "k3s1/pod:mongo"); !f.Exposed {
		t.Errorf("Ingress : exposé %v", f.Exposed)
	}
	// De même pour une route de la Gateway API (issue 48).
	st = kubeExposeSeed(t, []string{"10.10.0.11"}, append(ports, "0.0.0.0:443->mongo.example.org (HTTPRoute mongo-ui, Gateway web)"), "")
	if _, f := kubeExposeState(t, st, "k3s1/pod:mongo"); !f.Exposed {
		t.Errorf("HTTPRoute : exposé %v", f.Exposed)
	}
}

// Chart seul (aucune cible hôte pour le nœud) : rien ne dit que la VM n'a pas d'adresse
// publique 1:1 (k3s sur AWS pose providerID k3s://, que le connecteur accepte). Adresses privées :
// « Vérifier », qui les nomme, mais le bonus et la raison « exposed » restent ; la décision
// « pas exposée » les retire.
func TestKubeNodePortNoHostTarget(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:mongo", []Pkg{{Ecosystem: "Debian:12", Name: "libssl3", Version: "3.0.11-1"}}, ""))
	must(t, st.SyncTargets(ctx, "prod", []Target{{
		ID: "prod/pod:mongo", Kind: KindContainer, Name: "data/mongo", Image: "mongo:7", Source: "image:mongo", State: "running", Own: true,
		PublicPorts: []string{"0.0.0.0:30017->27017/tcp"}, Addresses: []string{"172.31.5.10"},
		Deploy: &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerHelm, Namespace: "data", Workload: "StatefulSet/mongo"},
	}}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "SSL-1", Severity: "HIGH", Score: 7.5}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "libssl3", "3.0.11-1"}, []PkgVuln{{VulnID: "SSL-1", Fixed: "3.0.15-1"}}))
	a, f := kubeExposeState(t, st, "prod/pod:mongo")
	if a == nil || !a.ToCheck || !strings.Contains(strings.Join(a.Steps, " | "), "172.31.5.10") {
		t.Fatalf("geste : %+v", a)
	}
	if !f.Exposed || f.Priority != 40 || !hasReason(f, "exposed") {
		t.Errorf("constat : exposé %v, priorité %d, raisons %v", f.Exposed, f.Priority, f.Reasons)
	}
	// QA 10 : le bonus reste, mais la raison ne dit pas un fait que le geste dit inconnu.
	if r := reasonOf(f, "exposed"); !f.ExposureUnsure || r.Basis != relevance.Assumed || r.Text != relevance.ExposedUnsureText {
		t.Errorf("raison exposed : à vérifier %v, %+v", f.ExposureUnsure, r)
	}
	if d := remedyOf(f, FixReduce); !strings.HasPrefix(d, "La cible peut être joignable") {
		t.Errorf("réduire l'exposition : %q", d)
	}
	must(t, st.SetExposureDecision(ctx, "prod/pod:mongo", false, "Security Group fermé sur 30017"))
	if _, f = kubeExposeState(t, st, "prod/pod:mongo"); f.Exposed || f.ExposureUnsure || f.Priority != 30 {
		t.Errorf("décision « pas exposée » : exposé %v (à vérifier %v), priorité %d", f.Exposed, f.ExposureUnsure, f.Priority)
	}
}

// Issue 36 : « cette cible n'est pas exposée », posée sur la cible ou sur son geste « expose »
// (faux positif) : le geste sort des urgents, les constats gardent leur statut mais perdent le
// bonus et la raison « exposed » ; la note va à l'historique ; la décision tombe dès que
// l'exposition change (nouveau port, adresse publique).
func TestExposureDecision(t *testing.T) {
	ctx := context.Background()
	ports := []string{"0.0.0.0:30017->27017/tcp"}
	st := kubeExposeSeed(t, []string{"10.10.0.11", "203.0.113.9"}, ports, "")
	a, _ := kubeExposeState(t, st, "k3s1/pod:mongo")
	if a == nil || !a.Urgent {
		t.Fatalf("geste : %+v", a)
	}
	if _, err := st.SetActionDecision(ctx, a.ID, StatusFalsePositive, "", time.Time{}); !errors.Is(err, ErrNote) {
		t.Errorf("faux positif sans note : %v", err)
	}
	if _, err := st.SetActionDecision(ctx, "image|x", StatusFalsePositive, "note", time.Time{}); err == nil {
		t.Error("faux positif sur un geste qui n'est pas « expose » : accepté")
	}
	_, err := st.SetActionDecision(ctx, a.ID, StatusFalsePositive, "NAT d'Incus : aucune route depuis Internet", time.Time{})
	must(t, err)
	got, f := kubeExposeState(t, st, "k3s1/pod:mongo")
	if got == nil || got.Urgent || !got.Decided() || got.Decision.Status != StatusFalsePositive || got.Decision.Note != "NAT d'Incus : aucune route depuis Internet" {
		t.Fatalf("geste décidé : %+v", got)
	}
	if f.Exposed || f.Priority != 30 || hasReason(f, "exposed") || f.Status != StatusOpen {
		t.Errorf("constat : exposé %v, priorité %d, statut %q, raisons %v", f.Exposed, f.Priority, f.Status, f.Reasons)
	}
	ts, err := st.TargetSummary(ctx, "k3s1/pod:mongo")
	must(t, err)
	if d := ts.NotExposed; d == nil || d.Lapsed || d.Note == "" {
		t.Errorf("décision sur la cible : %+v", d)
	}
	hist, _, err := st.History(ctx, Scope{}, HistoryFilter{Since: time.Now().Add(-time.Hour)})
	must(t, err)
	if !slices.ContainsFunc(hist, func(e HistoryEvent) bool {
		return e.Status == StatusFalsePositive && e.Note == "NAT d'Incus : aucune route depuis Internet" && e.ActionID == a.ID
	}) {
		t.Errorf("historique : %+v", hist)
	}

	// Un nouveau port publié : la décision tombe, le geste et le bonus reviennent.
	must(t, st.SyncTargets(ctx, "k3s1", []Target{
		{ID: "k3s1/host", Kind: KindHost, Name: "k3s1", Source: "host:k3s1"},
		{
			ID: "k3s1/pod:mongo", Kind: KindContainer, Name: "data/mongo", Image: "mongo:7", Source: "image:mongo", State: "running", Own: true,
			PublicPorts: append(ports, "0.0.0.0:30018->27018/tcp"), Addresses: []string{"10.10.0.11", "203.0.113.9"},
			Deploy: &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerHelm, Namespace: "data", Workload: "StatefulSet/mongo"},
		},
	}, ""))
	got, f = kubeExposeState(t, st, "k3s1/pod:mongo")
	if got == nil || !got.Urgent || got.Decision == nil || !got.Decision.Lapsed || !strings.Contains(got.Decision.Why, "30018") || !f.Exposed {
		t.Errorf("nouveau port : geste %+v, exposé %v", got, f.Exposed)
	}
}

// La décision posée sur la cible elle-même (sans geste : un conteneur web publié) ; elle tombe
// quand une adresse publique apparaît, et se retire.
func TestExposureDecisionTarget(t *testing.T) {
	ctx := context.Background()
	ports := []string{"0.0.0.0:30017->27017/tcp"}
	st := kubeExposeSeed(t, []string{"10.10.0.11"}, ports, "")
	if err := st.SetExposureDecision(ctx, "k3s1/host", false, "rien d'exposé"); !errors.Is(err, ErrInvalid) {
		t.Errorf("cible sans exposition : %v", err)
	}
	if err := st.SetExposureDecision(ctx, "k3s1/pod:mongo", false, " "); !errors.Is(err, ErrNote) {
		t.Errorf("sans note : %v", err)
	}
	before := dataGen(t, st)
	must(t, st.SetExposureDecision(ctx, "k3s1/pod:mongo", false, "pont privé d'Incus"))
	if dataGen(t, st) == before { // l'autre processus (collecteur, alertes) doit la voir
		t.Error("décision non comptée dans data_gen")
	}
	a, _ := kubeExposeState(t, st, "k3s1/pod:mongo")
	if a == nil || !a.Decided() || a.Decision.Status != StatusFalsePositive {
		t.Fatalf("geste « Vérifier » décidé par la cible : %+v", a)
	}
	// Une adresse publique apparaît sur un nœud : la décision tombe.
	must(t, st.SyncTargets(ctx, "k3s1", []Target{
		{ID: "k3s1/host", Kind: KindHost, Name: "k3s1", Source: "host:k3s1"},
		{
			ID: "k3s1/pod:mongo", Kind: KindContainer, Name: "data/mongo", Image: "mongo:7", Source: "image:mongo", State: "running", Own: true,
			PublicPorts: ports, Addresses: []string{"10.10.0.11", "198.51.100.4"},
			Deploy: &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerHelm, Namespace: "data", Workload: "StatefulSet/mongo"},
		},
	}, ""))
	a, f := kubeExposeState(t, st, "k3s1/pod:mongo")
	if a == nil || !a.Urgent || !f.Exposed || a.Decision == nil || !a.Decision.Lapsed || !strings.Contains(a.Decision.Why, "198.51.100.4") {
		t.Errorf("adresse publique : geste %+v, exposé %v", a, f.Exposed)
	}
	ts, err := st.TargetSummary(ctx, "k3s1/pod:mongo")
	must(t, err)
	if d := ts.NotExposed; d == nil || !d.Lapsed {
		t.Errorf("décision tombée sur la cible : %+v", d)
	}
	// Retirée : plus rien.
	must(t, st.SetExposureDecision(ctx, "k3s1/pod:mongo", true, ""))
	if ts, err := st.TargetSummary(ctx, "k3s1/pod:mongo"); err != nil || ts.NotExposed != nil {
		t.Errorf("retirée : %+v, %v", ts.NotExposed, err)
	}
}

// Sur l'hôte : la base de l'hôte décidée non exposée ne donne plus le bonus à ses paquets.
func TestExposureDecisionHost(t *testing.T) {
	ctx := context.Background()
	st := exposeSeed(t, []string{"203.0.113.7"})
	if _, exposed := exposeState(t, st); !exposed {
		t.Fatal("PG-1 non exposé au départ")
	}
	must(t, st.SetExposureDecision(ctx, "db1/host", false, "pare-feu de l'hébergeur : 5432 fermé"))
	if _, exposed := exposeState(t, st); exposed {
		t.Error("PG-1 encore exposé")
	}
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	for _, a := range plan.Actions {
		if a.Kind == ActExpose && a.Targets[0].ID == "db1/host" && (a.Urgent || !a.Decided()) {
			t.Errorf("geste de la base : %+v", a)
		}
	}
}
