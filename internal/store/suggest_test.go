package store

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

func TestRuleSuggestions(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.SyncTargets(ctx, "vps1", []Target{
		{ID: "vps1/container:shop", Kind: KindContainer, Name: "shop", CoolifyProject: "Client A"},
		{ID: "vps1/container:blog", Kind: KindContainer, Name: "blog", CoolifyProject: "perso"},
		{ID: "vps1/container:odd", Kind: KindContainer, Name: "odd", CoolifyProject: "a*b"},
	}, ""))
	must(t, st.SyncTargets(ctx, "k3s1", []Target{
		{ID: "k3s1/pod:a", Kind: KindContainer, Name: "a", Deploy: &report.Deploy{Runtime: report.RuntimeKube, Cluster: "prod-eu", Namespace: "boutique"}},
		{ID: "k3s1/pod:dns", Kind: KindContainer, Name: "dns", Deploy: &report.Deploy{Runtime: report.RuntimeKube, Cluster: "prod-eu", Namespace: "kube-system"}},
	}, ""))
	sgs, err := st.RuleSuggestions(ctx, WholeFleet)
	must(t, err)
	by := map[string]RuleSuggestion{}
	for _, sg := range sgs {
		by[sg.Key] = sg
	}
	if sg := by[SuggestCoolify]; !slices.Equal(sg.Rules, []string{"Client A=project:client a", "perso=project:perso"}) || sg.Left != 3 {
		t.Errorf("Coolify (un joker n'est pas un nom de dossier) : %+v", sg)
	}
	if sg := by[SuggestCluster]; !slices.Equal(sg.Rules, []string{"prod-eu=cluster:prod-eu"}) || sg.Left != 3 {
		t.Errorf("cluster : %+v", sg)
	}
	if sg := by[SuggestNamespace]; !slices.Equal(sg.Rules, []string{"boutique=namespace:boutique"}) {
		t.Errorf("espace de noms (sans ceux du système) : %+v", sg)
	}
	if sg := by[SuggestNode]; len(sg.Folders) != 2 {
		t.Errorf("machines : %+v", sg)
	}
	// Les règles proposées rangent bien ce qu'elles annoncent.
	must(t, st.SetFleetRules(ctx, strings.Join(by[SuggestCoolify].Rules, "\n"), ""))
	folders, err := st.Folders(ctx, WholeFleet)
	must(t, err)
	if len(folders) != 2 || folders[0].Name != "Client A" || folders[0].Targets != 1 {
		t.Fatalf("dossiers obtenus : %+v", folders)
	}
	// Acceptée, une proposition disparaît ; un nom de dossier déjà réglé n'est pas repris.
	if _, ok, _ := st.Suggestion(ctx, SuggestCoolify); ok {
		t.Error("proposition acceptée encore proposée")
	}
	must(t, st.SetFleetRules(ctx, "prod-eu=node:k3s1", ""))
	if _, ok, _ := st.Suggestion(ctx, SuggestCluster); ok {
		t.Error("un dossier déjà réglé ne doit pas être réécrit")
	}
}
