package ingest

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
)

// podOf : le conteneur du Deployment d'un pod, name étant « espace/charge ».
func podOf(cluster, name, image string) report.Container {
	ns, wl, _ := strings.Cut(name, "/")
	return report.Container{
		Name: name, Image: image, ImageID: "sha256:" + image, State: "running",
		Deploy: &report.Deploy{Runtime: report.RuntimeKube, Cluster: cluster, Namespace: ns, Workload: "Deployment/" + wl, Container: wl},
	}
}

func joinSecondary(t *testing.T, st *store.Store, name string) {
	t.Helper()
	ctx := context.Background()
	tok, _, err := st.CreateJoinToken(ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.JoinNode(ctx, tok, name, "clé-"+name, "v0.20.0"); err != nil {
		t.Fatal(err)
	}
}

func targetIDs(t *testing.T, st *store.Store) []string {
	t.Helper()
	ov, err := st.Overview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, x := range ov.Targets {
		ids = append(ids, x.ID)
	}
	slices.Sort(ids)
	return ids
}

// QA 10 : le chart lit tout le cluster, l'Argonis de chaque agent k3s lit les pods de son nœud
// (le schéma de docs/kubernetes.md). Un agent ne voit pas le pod du chart (l'identité du kubelet
// ne liste que les pods de son nœud) : c'est le principal qui retire ses pods, sans quoi chaque
// faille d'un pod est comptée deux fois.
func TestAgentPodsYieldToChart(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	agent := func() report.Report {
		return report.Report{
			HostName: "agent-1", DockerOK: true, IntervalS: 3600,
			Images: map[string]report.Inventory{"sha256:mongo": {}, "sha256:outil": {}},
			Kube:   &report.KubeCluster{Cluster: "banc", Node: "agent-1"},
			Containers: []report.Container{
				podOf("banc", "bases/mongo", "mongo"),
				// Un espace de noms que le chart ignore (ARGONIS_KUBE_IGNORE_NAMESPACES) : ce pod
				// n'est lu que par l'agent, il reste le sien.
				podOf("banc", "interne/cache", "cache"),
				{Name: "outil", Image: "outil", ImageID: "sha256:outil", State: "running", Deploy: &report.Deploy{Runtime: report.RuntimeDocker}},
			},
		}
	}
	joinSecondary(t, st, "agent-1")
	// L'agent envoie avant que le chart soit là : ses pods comptent.
	if err := Apply(ctx, st, "agent-1", store.RoleSecondary, agent()); err != nil {
		t.Fatal(err)
	}
	if ids := targetIDs(t, st); !slices.Contains(ids, "agent-1/container:bases/mongo") {
		t.Fatalf("sans chart, les pods de l'agent sont perdus : %v", ids)
	}

	// Le chart, en principal dans le cluster, lit tous les pods.
	chart := report.Report{
		NoHost: true, DockerOK: true, IntervalS: 3600, Images: map[string]report.Inventory{"sha256:mongo": {}},
		Kube:       &report.KubeCluster{Cluster: "banc", Nodes: []string{"srv-1", "agent-1", "agent-2"}},
		Containers: []report.Container{podOf("banc", "bases/mongo", "mongo")},
	}
	if err := Apply(ctx, st, "banc", store.RolePrimary, chart); err != nil {
		t.Fatal(err)
	}
	// Envoi suivant de l'agent : ses pods partent, son conteneur Docker et son hôte restent.
	if err := Apply(ctx, st, "agent-1", store.RoleSecondary, agent()); err != nil {
		t.Fatal(err)
	}
	ids := targetIDs(t, st)
	if slices.Contains(ids, "agent-1/container:bases/mongo") {
		t.Errorf("pod compté deux fois : %v", ids)
	}
	for _, want := range []string{"banc/container:bases/mongo", "agent-1/container:interne/cache", "agent-1/container:outil", "agent-1/host"} {
		if !slices.Contains(ids, want) {
			t.Errorf("%s manque : %v", want, ids)
		}
	}
	// Le principal ne redemande pas les images des pods : l'agent ne les analyse pas à chaque
	// tour pour rien. Celles de ses conteneurs Docker restent dues.
	miss, err := MissingImages(ctx, st, "agent-1", []string{"sha256:mongo", "sha256:nouveau-pod", "sha256:outil"})
	if err != nil || len(miss) != 0 {
		t.Errorf("images demandées à l'agent : %v (%v)", miss, err)
	}
	if miss, _ := MissingImages(ctx, st, "agent-1", []string{"sha256:cache"}); !slices.Equal(miss, []string{"sha256:cache"}) {
		t.Errorf("image du pod que seul l'agent lit : %v", miss)
	}
	if err := st.ReplacePackages(ctx, ImageSource("agent-1", "sha256:outil"), nil, "lecture impossible"); err != nil {
		t.Fatal(err)
	}
	if miss, _ := MissingImages(ctx, st, "agent-1", []string{"sha256:nouveau-pod", "sha256:outil"}); !slices.Equal(miss, []string{"sha256:outil"}) {
		t.Errorf("image Docker à relire : %v", miss)
	}
	nodes, err := st.Nodes(ctx, store.WholeFleet)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if n.Name == "agent-1" && !strings.Contains(n.LastError, "1 conteneurs de pods de ce nœud non comptés une seconde fois : Argonis les lit déjà dans un pod (machine banc, cluster banc)") {
			t.Errorf("agent-1 ne dit pas pourquoi ses pods manquent : %q", n.LastError)
		}
	}

	// Un autre cluster, ou un nœud que le chart ne liste pas, garde ses pods.
	other := agent()
	other.Kube = &report.KubeCluster{Cluster: "preprod", Node: "pp-1"}
	other.Containers[0] = podOf("preprod", "catalogue/api", "mongo")
	// Une machine qui se dit lectrice de preprod sans rapporter ses pods (mal réglée, ou
	// compromise) ne fait disparaître ceux de personne.
	joinSecondary(t, st, "menteur")
	liar := report.Report{NoHost: true, DockerOK: true, IntervalS: 3600, Images: map[string]report.Inventory{}, Kube: &report.KubeCluster{Cluster: "preprod"}}
	if err := Apply(ctx, st, "menteur", store.RoleSecondary, liar); err != nil {
		t.Fatal(err)
	}
	joinSecondary(t, st, "pp-1")
	if err := Apply(ctx, st, "pp-1", store.RoleSecondary, other); err != nil {
		t.Fatal(err)
	}
	if ids := targetIDs(t, st); !slices.Contains(ids, "pp-1/container:catalogue/api") {
		t.Errorf("pod d'un autre cluster retiré : %v", ids)
	}
	if r, err := st.ClusterReader(ctx, "agent-9", "banc", "agent-9", time.Now()); err != nil || r != "" {
		t.Errorf("nœud absent de la liste du chart : lecteur %q (%v)", r, err)
	}
	// Un chart qui n'envoie plus rien (désinstallé) ne cache pas les pods des nœuds.
	if r, err := st.ClusterReader(ctx, "agent-1", "banc", "agent-1", time.Now().Add(4*time.Hour)); err != nil || r != "" {
		t.Errorf("chart silencieux : lecteur %q (%v)", r, err)
	}
}

// QA 11 : le chart rapporte un pod mais n'a pas pu lire son image (absente du registre,
// importée à la main dans containerd, registre privé sans pullSecrets). L'agent, qui la lit par
// containerd, garde le pod et ses failles, et son image lui reste demandée ; le pod passe au chart
// au tour qui suit sa lecture. Avant, il était cédé quand même et ses failles n'étaient plus
// nulle part.
func TestAgentKeepsPodsTheChartCannotRead(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	joinSecondary(t, st, "agent-1")

	const pod = "agent-1/container:argonis/collector"
	collector := podOf("banc", "argonis/collector", "collector")
	chart := func(inv map[string]report.Inventory) {
		t.Helper()
		r := report.Report{
			NoHost: true, DockerOK: true, IntervalS: 3600, Images: inv,
			Kube:       &report.KubeCluster{Cluster: "banc", Nodes: []string{"srv-1", "agent-1"}},
			Containers: []report.Container{collector},
		}
		if err := Apply(ctx, st, "banc", store.RolePrimary, r); err != nil {
			t.Fatal(err)
		}
	}
	// Premier envoi de l'agent : ses conteneurs, sans les images (elles suivent par lots).
	agent := func() {
		t.Helper()
		r := report.Report{
			HostName: "agent-1", DockerOK: true, IntervalS: 3600, Images: map[string]report.Inventory{},
			Kube: &report.KubeCluster{Cluster: "banc", Node: "agent-1"}, Containers: []report.Container{collector},
		}
		if err := Apply(ctx, st, "agent-1", store.RoleSecondary, r); err != nil {
			t.Fatal(err)
		}
	}
	kept := func(step string, want bool) {
		t.Helper()
		ov, err := st.Overview(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got := slices.ContainsFunc(ov.Targets, func(x store.TargetSummary) bool { return x.ID == pod })
		if got != want {
			t.Errorf("%s : pod gardé par l'agent %v, voulu %v", step, got, want)
		}
		miss, err := MissingImages(ctx, st, "agent-1", []string{"sha256:collector"})
		if err != nil {
			t.Fatal(err)
		}
		if asked := len(miss) == 1; asked != want {
			t.Errorf("%s : image demandée à l'agent %v, voulu %v", step, asked, want)
		}
	}

	// Le chart a rapporté le pod, son image n'est pas encore lue : l'agent le garde.
	chart(map[string]report.Inventory{})
	agent()
	kept("image du chart pas encore lue", true)

	// Le chart n'a pas pu lire l'image : l'agent le garde toujours.
	chart(map[string]report.Inventory{"sha256:collector": {Error: "image absente du registre : ghcr.io/exemple/collector@sha256:… (retirée du registre, nettoyée ou chargée à la main)"}})
	agent()
	kept("image en échec au chart", true)

	// Le chart la lit enfin : le pod lui passe à l'envoi suivant de l'agent.
	chart(map[string]report.Inventory{"sha256:collector": {Packages: []report.Package{{Ecosystem: "Go", Name: "golang.org/x/net", Version: "0.1.0"}}}})
	agent()
	kept("image lue par le chart", false)

	// Une relecture ratée garde l'inventaire précédent du chart : le pod reste au chart.
	chart(map[string]report.Inventory{"sha256:collector": {Error: "registre injoignable"}})
	agent()
	kept("relecture ratée au chart", false)
}

// Le chart en secondaire d'un principal hors du cluster : même chose ; révoqué, il ne cache plus
// rien.
func TestAgentPodsYieldToSecondaryChart(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	joinSecondary(t, st, "chart-banc")
	joinSecondary(t, st, "agent-1")
	chart := report.Report{
		NoHost: true, DockerOK: true, IntervalS: 3600, Images: map[string]report.Inventory{"sha256:mongo": {}},
		Kube:       &report.KubeCluster{Cluster: "banc"},
		Containers: []report.Container{podOf("banc", "bases/mongo", "mongo")},
	}
	if err := Apply(ctx, st, "chart-banc", store.RoleSecondary, chart); err != nil {
		t.Fatal(err)
	}
	agent := report.Report{
		HostName: "agent-1", DockerOK: true, IntervalS: 3600, Images: map[string]report.Inventory{"sha256:mongo": {}},
		Kube:       &report.KubeCluster{Cluster: "banc", Node: "agent-1"},
		Containers: []report.Container{podOf("banc", "bases/mongo", "mongo")},
	}
	if err := Apply(ctx, st, "agent-1", store.RoleSecondary, agent); err != nil {
		t.Fatal(err)
	}
	if ids := targetIDs(t, st); slices.Contains(ids, "agent-1/container:bases/mongo") || !slices.Contains(ids, "chart-banc/container:bases/mongo") {
		t.Errorf("chart secondaire : %v", ids)
	}
	if err := st.RevokeNode(ctx, "chart-banc"); err != nil {
		t.Fatal(err)
	}
	if err := Apply(ctx, st, "agent-1", store.RoleSecondary, agent); err != nil {
		t.Fatal(err)
	}
	if ids := targetIDs(t, st); !slices.Contains(ids, "agent-1/container:bases/mongo") {
		t.Errorf("chart révoqué : les pods de l'agent restent cachés : %v", ids)
	}
}
