package store

import (
	"context"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// Tour 7 : Docker installé après une installation qui l'avait coupé (ARGONIS_DOCKER=false) ne
// passe plus en silence. Chaque source présente mais coupée devient un geste d'entretien qui dit
// ce qui n'est pas lu, avec la commande qui ne change que la ligne « =false ».
func TestOffSources(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	must(t, st.ReplaceScanSources(ctx, "srv-a", report.RuntimeSourceKinds, []report.Source{
		{Kind: report.SourceDocker, Off: true, Items: 21},
		{Kind: report.SourceKube, Off: true, Node: "srv-a"},
	}, true))
	must(t, st.ReplaceScanSources(ctx, "srv-a", []string{report.SourceCoolify}, []report.Source{{Kind: report.SourceCoolify, Off: true}}, true))
	must(t, st.ReplaceScanSources(ctx, "srv-a", []string{report.SourceIncus}, []report.Source{{Kind: report.SourceIncus, Off: true}}, true))

	p, err := st.Actions(ctx, "", "")
	must(t, err)
	titles := map[string]Action{}
	for _, a := range byKind(p, ActUnread) {
		titles[a.Title] = a
	}
	docker, ok := titles["Docker tourne sur srv-a mais n'est pas lu (21 conteneurs)"]
	if !ok {
		t.Fatalf("geste Docker absent : %v", titles)
	}
	if docker.Command != "sudo sed -i -E 's/^ARGONIS_DOCKER=(false|False|FALSE|0|f|F)$/ARGONIS_DOCKER=auto/' /etc/argonis/*.env\nsudo systemctl restart argonis-collector" {
		t.Errorf("commande Docker : %q", docker.Command)
	}
	for _, title := range []string{
		"Kubernetes tourne sur srv-a mais ses pods ne sont pas lus",
		"Incus tourne sur srv-a mais ses instances ne sont pas lues",
		"Coolify tourne sur srv-a mais n'est pas relié à Argonis",
	} {
		if _, ok := titles[title]; !ok {
			t.Errorf("geste absent : %q (%v)", title, titles)
		}
	}
	if c := titles["Coolify tourne sur srv-a mais n'est pas relié à Argonis"]; c.Command != "" || !strings.Contains(strings.Join(c.Steps, " "), "Réglages › Connecteurs") {
		t.Errorf("Coolify : %q %v", c.Command, c.Steps)
	}

	// Les conteneurs de Coolify sont lus (par Docker) : il ne compte pas parmi les sources non lues.
	ss, err := st.ScanSources(ctx, WholeFleet)
	must(t, err)
	missing := 0
	for _, s := range ss {
		if s.Missing() {
			missing++
		}
		if s.Kind == report.SourceDocker && s.Line() != "Docker de srv-a : présent, non lu (ARGONIS_DOCKER=false), 21 conteneurs" {
			t.Errorf("ligne : %q", s.Line())
		}
	}
	if missing != 3 {
		t.Errorf("sources non lues : %d, attendu 3 (Docker, nœud, Incus)", missing)
	}

	// Un nœud coupé dont le chart lit tout le cluster n'est pas une source perdue.
	must(t, st.ReplaceKubeCoverage(ctx, "argonis-chart", &report.KubeCluster{Cluster: "prod", Nodes: []string{"srv-a", "srv-b"}}))
	ss, err = st.ScanSources(ctx, WholeFleet)
	must(t, err)
	for _, s := range ss {
		if s.Kind == report.SourceKube {
			t.Errorf("nœud lu par le chart encore signalé : %+v", s)
		}
	}
}

// Sur un secondaire, la commande redémarre son service ; la commande ne touche qu'une ligne.
func TestOffHowSecondary(t *testing.T) {
	steps, cmd := offHow(&ScanSource{Source: report.Source{Kind: report.SourceIncus, Off: true}, Reporter: "srv-b", Secondary: true})
	if cmd != "sudo sed -i -E 's/^ARGONIS_INCUS=(false|False|FALSE|0|f|F)$/ARGONIS_INCUS=auto/' /etc/argonis/*.env\nsudo systemctl restart argonis-secondary" {
		t.Errorf("commande : %q", cmd)
	}
	if !strings.Contains(strings.Join(steps, " "), "écarter ce geste") {
		t.Errorf("étapes : %v", steps)
	}
}
