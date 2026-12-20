package store

import (
	"context"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// env:prod relève la criticité (+10), env:test l'abaisse (−15) ; un choix à la main l'emporte.
func TestLabelCriticality(t *testing.T) {
	ctx := context.Background()
	st := seedPriority(t)
	prio := func(c context.Context, target string) map[string]int {
		t.Helper()
		fs, err := st.Findings(c, FindingFilter{All: true})
		must(t, err)
		out := map[string]int{}
		for _, f := range fs {
			if f.TargetName == target {
				out[f.VulnID] = f.Priority
			}
		}
		return out
	}
	web, db := prio(ctx, "web"), prio(ctx, "db")
	must(t, st.SetFleetRules(ctx, "", "env:prod=name:web\nenv:test=name:db"))
	web2, db2 := prio(ctx, "web"), prio(ctx, "db")
	for id, p := range web {
		if web2[id] != min(100, p+10) {
			t.Errorf("env:prod %s : %d → %d", id, p, web2[id])
		}
	}
	for id, p := range db {
		if db2[id] != max(0, p-15) {
			t.Errorf("env:test %s : %d → %d", id, p, db2[id])
		}
	}
	must(t, st.SetCriticality(ctx, "vps1/container:web", CriticalityLow))
	for id, p := range prio(ctx, "web") {
		if p != max(0, web[id]-15) {
			t.Errorf("la criticité manuelle l'emporte sur l'étiquette : %s %d", id, p)
		}
	}
	// Le filtre par étiquette, comme celui par dossier.
	fs, err := st.Findings(WithLabel(ctx, "ENV:TEST"), FindingFilter{All: true})
	must(t, err)
	if len(fs) != len(db) || fs[0].TargetName != "db" {
		t.Fatalf("étiquette env:test : %d constats", len(fs))
	}
	ov, err := st.Overview(WithFolder(WithLabel(ctx, "env:prod"), NoFolder))
	must(t, err)
	if len(ov.Targets) != 1 || ov.Targets[0].Name != "web" {
		t.Fatalf("dossier et étiquette combinés : %+v", ov.Targets)
	}
}

func TestEnvSuggestion(t *testing.T) {
	cases := map[string]string{
		"boutique-prod": LabelProd, "shop_staging": LabelTest, "preprod": LabelTest,
		"product": "", "db-prod-1": LabelProd, "Recette": LabelTest, "": "",
	}
	for name, want := range cases {
		if got := envOf(name); got != want {
			t.Errorf("envOf(%q) = %q, attendu %q", name, got, want)
		}
	}
	ctx := context.Background()
	st := openTest(t)
	kube := func(ns string) *report.Deploy {
		return &report.Deploy{Runtime: report.RuntimeKube, Cluster: "c1", Namespace: ns}
	}
	must(t, st.SyncTargets(ctx, "k3s1", []Target{
		{ID: "k3s1/pod:a", Kind: KindContainer, Name: "a", Deploy: kube("boutique-prod")},
		{ID: "k3s1/pod:b", Kind: KindContainer, Name: "b", Deploy: kube("boutique-staging")},
		{ID: "k3s1/pod:c", Kind: KindContainer, Name: "c", Deploy: kube("product")},
	}, ""))
	must(t, st.SyncTargets(ctx, "db-prod", []Target{{ID: "db-prod/host", Kind: KindHost, Name: "db-prod"}}, ""))
	sg, ok, err := st.Suggestion(ctx, SuggestEnv)
	must(t, err)
	if !ok || !sg.Labels || len(sg.Rules) != 2 || sg.Rules[0] != "env:prod=namespace:boutique-prod,node:db-prod" || sg.Rules[1] != "env:test=namespace:boutique-staging" {
		t.Fatalf("étiquettes proposées : %+v", sg)
	}
	must(t, st.SetFleetRules(ctx, "", sg.Rules[0]+"\n"+sg.Rules[1]))
	if _, ok, _ := st.Suggestion(ctx, SuggestEnv); ok {
		t.Error("étiquettes posées : plus rien à proposer")
	}
}
