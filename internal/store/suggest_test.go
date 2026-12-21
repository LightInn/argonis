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

// Deux clusters, cinq équipes de deux espaces de noms chacune (tour 8) : un dossier par équipe,
// pas un par espace, et l'environnement lu dans le nom du cluster.
func TestTeamAndClusterEnvSuggestions(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	teams := []string{"paiement", "catalogue", "compte", "recherche", "panier"}
	for _, cl := range []struct{ node, cluster string }{{"k3s-a", "prod"}, {"k3s-b", "preprod"}} {
		var ts []Target
		for _, team := range teams {
			for _, part := range []string{"api", "jobs"} {
				ns := team + "-" + part
				ts = append(ts, Target{ID: cl.node + "/pod:" + ns, Kind: KindContainer, Name: ns, Deploy: &report.Deploy{Runtime: report.RuntimeKube, Cluster: cl.cluster, Namespace: ns}})
			}
		}
		ts = append(ts, Target{ID: cl.node + "/pod:outils", Kind: KindContainer, Name: "outils", Deploy: &report.Deploy{Runtime: report.RuntimeKube, Cluster: cl.cluster, Namespace: "outils"}})
		must(t, st.SyncTargets(ctx, cl.node, ts, ""))
	}
	sgs, err := st.RuleSuggestions(ctx, WholeFleet)
	must(t, err)
	by := map[string]RuleSuggestion{}
	for _, sg := range sgs {
		by[sg.Key] = sg
	}
	if sg := by[SuggestNamespace]; len(sg.Folders) != 11 {
		t.Errorf("par espace de noms : %d dossiers", len(sg.Folders))
	}
	pre := by[SuggestNSPrefix]
	want := []string{
		"catalogue=namespace:catalogue-*", "compte=namespace:compte-*", "outils=namespace:outils",
		"paiement=namespace:paiement-*", "panier=namespace:panier-*", "recherche=namespace:recherche-*",
	}
	if !slices.Equal(pre.Rules, want) || len(pre.Folders) != 6 || pre.Folders[0].Targets != 4 {
		t.Errorf("par préfixe : %+v", pre)
	}
	if env := by[SuggestEnv]; !slices.Equal(env.Rules, []string{"env:prod=cluster:prod", "env:test=cluster:preprod"}) {
		t.Errorf("environnement d'après le cluster : %+v", env)
	}
	must(t, st.SetFleetRules(ctx, strings.Join(pre.Rules, "\n"), strings.Join(by[SuggestEnv].Rules, "\n")))
	folders, err := st.Folders(ctx, WholeFleet)
	must(t, err)
	if len(folders) != 6 {
		t.Fatalf("dossiers obtenus : %+v", folders)
	}
	// Rangées, les équipes ne sont plus proposées ; l'environnement non plus.
	if _, ok, _ := st.Suggestion(ctx, SuggestNSPrefix); ok {
		t.Error("préfixes déjà réglés encore proposés")
	}
	if _, ok, _ := st.Suggestion(ctx, SuggestEnv); ok {
		t.Error("environnement déjà étiqueté encore proposé")
	}
}

func TestNSPrefix(t *testing.T) {
	for ns, want := range map[string]string{
		"paiement-api": "paiement", "paiement-api-prod": "paiement", "team-a-jobs": "team-a", "outils": "", "a--b": "", "prod-api": "prod",
		"paiement-prod": "paiement", "paiement-staging": "paiement", "prod": "", "compte-recette-dev": "compte",
	} {
		if got, _ := nsPrefix(ns); got != want {
			t.Errorf("nsPrefix(%q) = %q, attendu %q", ns, got, want)
		}
	}
}

// Le nommage équipe-environnement (relecture du tour 8) : paiement-prod et paiement-staging
// font l'équipe paiement, et paiement-prod ne fait pas un dossier à côté de paiement-api.
func TestTeamEnvNamespaces(t *testing.T) {
	for _, c := range []struct {
		spaces []string
		rules  []string
	}{
		{[]string{"paiement-prod", "paiement-staging", "compte-prod", "compte-staging"}, []string{"compte=namespace:compte-*", "paiement=namespace:paiement-*"}},
		{[]string{"paiement-prod", "paiement-api", "paiement-jobs", "outils"}, []string{"outils=namespace:outils", "paiement=namespace:paiement-*"}},
	} {
		ctx := context.Background()
		st := openTest(t)
		var ts []Target
		for _, ns := range c.spaces {
			ts = append(ts, Target{ID: "k3s/pod:" + ns, Kind: KindContainer, Name: ns, Deploy: &report.Deploy{Runtime: report.RuntimeKube, Cluster: "c1", Namespace: ns}})
		}
		must(t, st.SyncTargets(ctx, "k3s", ts, ""))
		sg, ok, err := st.Suggestion(ctx, SuggestNSPrefix)
		must(t, err)
		if !ok || !slices.Equal(sg.Rules, c.rules) {
			t.Errorf("%v : %v %+v", c.spaces, ok, sg)
			continue
		}
		must(t, st.SetFleetRules(ctx, strings.Join(sg.Rules, "\n"), ""))
		folders, err := st.Folders(ctx, WholeFleet)
		must(t, err)
		if len(folders) != len(c.rules) {
			t.Errorf("%v : dossiers obtenus %+v", c.spaces, folders)
		}
	}
}
