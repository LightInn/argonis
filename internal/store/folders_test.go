package store

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

func TestParseFleetRules(t *testing.T) {
	rules := ParseFleetRules("# commentaire\nclient-a=project:shop*, node:db1*\nperso=*blog*\nsans-motif=\n=orphelin\nenv:prod=namespace:prod*")
	if len(rules) != 3 {
		t.Fatalf("%+v", rules)
	}
	if rules[0].Name != "client-a" || rules[0].Patterns[0] != (FleetPattern{"project", "shop*"}) || rules[0].Patterns[1] != (FleetPattern{"node", "db1*"}) {
		t.Errorf("motifs typés : %+v", rules[0])
	}
	if rules[1].Patterns[0] != (FleetPattern{"", "*blog*"}) {
		t.Errorf("motif nu : %+v", rules[1])
	}
	// Une étiquette « clé:valeur » : le nom s'arrête au premier « = ».
	if rules[2].Name != "env:prod" || rules[2].Patterns[0] != (FleetPattern{"namespace", "prod*"}) {
		t.Errorf("étiquette : %+v", rules[2])
	}
	if CheckFleetRule("sans-egal") == nil || CheckFleetRule("# ok") != nil || CheckFleetRule("a=b") != nil {
		t.Error("validation d'une ligne")
	}
}

func TestFleetPlace(t *testing.T) {
	fl := fleet{
		folders: ParseFleetRules("client-a=project:shop*\nk8s=cluster:k3s*\nimages=image:ghcr.io/moi/*"),
		labels:  ParseFleetRules("env:prod=namespace:prod*\nweb=name:web*,project:shop*"),
	}
	shop := &Target{ID: "vps1/container:shop-web", Name: "shop-web", Project: "Shop", Node: "vps1"}
	pod := &Target{ID: "k3s1/pod:x", Name: "x", Node: "k3s1", Deploy: &report.Deploy{Runtime: report.RuntimeKube, Namespace: "prod-a"}}
	podEU := &Target{ID: "n1/pod:y", Name: "y", Node: "n1", Deploy: &report.Deploy{Runtime: report.RuntimeKube, Cluster: "k3s-eu"}}
	img := &Target{ID: "vps1/container:y", Name: "y", Image: "ghcr.io/moi/app:1.2@sha256:abc"}
	other := &Target{ID: "vps1/container:z", Name: "z", Node: "k3s-ish"}

	if f, l := fl.place(shop, targetSetting{}); f != "client-a" || !slices.Equal(l, []string{"web"}) {
		t.Errorf("shop : %q %v", f, l)
	}
	if f, l := fl.place(pod, targetSetting{}); f != "k8s" || !slices.Equal(l, []string{"env:prod"}) {
		t.Errorf("pod : %q %v", f, l)
	}
	if f, _ := fl.place(podEU, targetSetting{}); f != "k8s" {
		t.Errorf("cluster nommé : %q", f)
	}
	if f, _ := fl.place(img, targetSetting{}); f != "images" {
		t.Errorf("image sans tag ni condensat : %q", f)
	}
	// cluster: ne vaut que pour une cible Kubernetes.
	if f, _ := fl.place(other, targetSetting{}); f != "" {
		t.Errorf("conteneur hors cluster : %q", f)
	}
	// Le choix à la main l'emporte pour le dossier, s'ajoute pour les étiquettes.
	if f, l := fl.place(shop, targetSetting{folder: "perso", labels: "web, client:x"}); f != "perso" || !slices.Equal(l, []string{"web", "client:x"}) {
		t.Errorf("à la main : %q %v", f, l)
	}
}

func TestFolderScope(t *testing.T) {
	ctx := context.Background()
	st := seedPriority(t)
	st.EnableReadCache(time.Minute, 2)
	before, err := st.Findings(ctx, FindingFilter{All: true})
	must(t, err)

	must(t, st.SetFleetRules(ctx, "client-a=web", "env:prod=*"))
	gen, _ := st.DataGeneration(ctx)
	must(t, st.SetFleetRules(ctx, "client-a=web", "env:prod=*"))
	if g, _ := st.DataGeneration(ctx); g != gen {
		t.Error("des règles inchangées ne doivent rien écrire")
	}

	all, err := st.Findings(ctx, FindingFilter{All: true})
	must(t, err)
	if len(all) != len(before) {
		t.Fatalf("le dossier ne masque rien sans filtre : %d / %d", len(all), len(before))
	}
	a := WithFolder(ctx, "Client-A")
	in, err := st.Findings(a, FindingFilter{All: true})
	must(t, err)
	if len(in) != 2 || in[0].TargetName != "web" || in[0].Folder != "client-a" || !slices.Equal(in[0].Labels, []string{"env:prod"}) {
		t.Fatalf("dossier client-a : %+v", in)
	}
	none, err := st.Findings(WithFolder(ctx, NoFolder), FindingFilter{All: true})
	must(t, err)
	if len(none) != 1 || none[0].TargetName != "db" {
		t.Fatalf("sans dossier : %+v", none)
	}
	ov, err := st.Overview(a)
	must(t, err)
	if len(ov.Targets) != 1 || ov.Targets[0].Folder != "client-a" {
		t.Fatalf("vue d'ensemble du dossier : %+v", ov.Targets)
	}
	full, err := st.Overview(ctx)
	must(t, err)
	if len(full.Targets) != 2 {
		t.Fatalf("la vue d'ensemble complète ne change pas : %d cibles", len(full.Targets))
	}
	folders, err := st.Folders(a, WholeFleet)
	must(t, err)
	if len(folders) != 1 || folders[0] != (Folder{"client-a", 1}) {
		t.Fatalf("%+v", folders)
	}

	// À la main : db rejoint le dossier, web le quitte pour un autre.
	must(t, st.SetPlacement(ctx, []string{"vps1/container:db"}, "client-a", "client:x"))
	must(t, st.SetPlacement(ctx, []string{"vps1/container:web"}, "perso", ""))
	in, err = st.Findings(a, FindingFilter{All: true})
	must(t, err)
	if len(in) != 1 || in[0].TargetName != "db" || !slices.Equal(in[0].Labels, []string{"env:prod", "client:x"}) {
		t.Fatalf("après le choix à la main : %+v", in)
	}
	if f, l, err := st.Placement(ctx, "vps1/container:db"); err != nil || f != "client-a" || l != "client:x" {
		t.Fatalf("%q %q %v", f, l, err)
	}
	if st.SetPlacement(ctx, []string{"x"}, NoFolder, "") == nil || st.SetPlacement(ctx, []string{"x"}, "a=b", "") == nil {
		t.Error("nom de dossier invalide accepté")
	}
}

// Un instantané dérivé ne modifie jamais les parties partagées de l'instantané complet.
func TestFolderScopeSharesParts(t *testing.T) {
	ctx := context.Background()
	st := seedPriority(t)
	st.EnableReadCache(time.Minute, 2)
	must(t, st.SetFleetRules(ctx, "client-a=web", ""))
	sn, err := st.snapAll(ctx)
	must(t, err)
	sub := sn.inFolder("client-a", "")
	if sub != sn.inFolder("CLIENT-A", "") {
		t.Error("l'instantané dérivé doit être gardé")
	}
	for i := range sub.findings {
		f := &sub.findings[i]
		j := slices.IndexFunc(sn.findings, func(g Finding) bool { return g.TargetID == f.TargetID && g.VulnID == f.VulnID })
		if j < 0 || sn.findings[j].FindingTarget != f.FindingTarget || sn.findings[j].FindingVuln != f.FindingVuln {
			t.Fatalf("parties non partagées : %+v", f)
		}
	}
}

// Rouvrir une base à jour n'y écrit rien : ni migration rejouée, ni ligne de règles vide.
func TestReopenWritesNothing(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.db")
	st, err := Open(ctx, path)
	must(t, err)
	must(t, st.SetFleetRules(ctx, "", ""))
	gen, err := st.DataGeneration(ctx)
	must(t, err)
	must(t, st.Close())
	before, err := os.ReadFile(path)
	must(t, err)
	st, err = Open(ctx, path)
	must(t, err)
	must(t, st.SetFleetRules(ctx, "", "")) // le collecteur sans règle, à chaque démarrage
	if g, _ := st.DataGeneration(ctx); g != gen {
		t.Errorf("compteur de données : %d → %d", gen, g)
	}
	must(t, st.Close())
	after, err := os.ReadFile(path)
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Error("la base a changé à la réouverture")
	}
}
