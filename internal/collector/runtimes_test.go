package collector

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/docker"
)

type failingRuntime struct{}

func (failingRuntime) Containers(context.Context) ([]docker.Container, error) {
	return nil, errors.New("docker: socket absent")
}

func (failingRuntime) SaveImage(context.Context, string, string) (string, error) {
	return "", errors.New("jamais appelé")
}

// Docker et k3s sur la même machine : les conteneurs s'additionnent, chaque image est
// exportée par le moteur qui l'exécute.
func TestRuntimesRouteImages(t *testing.T) {
	ctx := context.Background()
	dk := &fakeDocker{containers: []docker.Container{{Name: "web", ImageID: "sha256:d"}}}
	k3s := &fakeDocker{containers: []docker.Container{{Name: "prod/api", ImageID: "sha256:k", Labels: map[string]string{NamespaceLabel: "prod"}}}}
	m := &Runtimes{Parts: []Runtime{dk, k3s}}
	cs, err := m.Containers(ctx)
	if err != nil || len(cs) != 2 {
		t.Fatalf("conteneurs : %+v %v", cs, err)
	}
	dir := t.TempDir()
	if _, err := m.SaveImage(ctx, "sha256:k", dir); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SaveImage(ctx, "sha256:d", dir); err != nil {
		t.Fatal(err)
	}
	if len(dk.saved) != 1 || dk.saved[0] != "sha256:d" || len(k3s.saved) != 1 || k3s.saved[0] != "sha256:k" {
		t.Fatalf("export mal routé : docker %v, k3s %v", dk.saved, k3s.saved)
	}
	if _, err := m.SaveImage(ctx, "sha256:inconnue", dir); err == nil {
		t.Fatal("image inconnue acceptée")
	}

	// Un moteur muet : la liste entière est indisponible (les cibles connues sont gardées).
	m = &Runtimes{Parts: []Runtime{failingRuntime{}, k3s}}
	if _, err := m.Containers(ctx); err == nil {
		t.Fatal("échec d'un moteur ignoré")
	}
}

// nodePods tient lieu du client k3s du nœud.
type nodePods struct {
	fakeDocker

	warns []string
}

func (*nodePods) NodeLocal() bool      { return true }
func (n *nodePods) Warnings() []string { return n.warns }

// k3s lancé avec --docker : Docker liste aussi les conteneurs des pods (et leurs « pause »).
// Ils ne sont comptés qu'une fois, côté pod.
func TestRuntimesK3sOnDocker(t *testing.T) {
	ctx := context.Background()
	kubelet := map[string]string{kubeletPodLabel: "uid-1"}
	dk := &fakeDocker{containers: []docker.Container{
		{ID: "c1", Name: "k8s_web_web-7d9f8c6b5d-a_prod_uid-1_0", ImageID: "sha256:d1", Labels: kubelet},
		{ID: "c2", Name: "k8s_web_web-7d9f8c6b5d-b_prod_uid-2_0", ImageID: "sha256:d1"},
		{ID: "p1", Name: "k8s_POD_web-7d9f8c6b5d-a_prod_uid-1_0", ImageID: "sha256:pause", Labels: kubelet},
		{ID: "n1", Name: "nginx", ImageID: "sha256:n"},
	}}
	k3s := &nodePods{fakeDocker: fakeDocker{containers: []docker.Container{
		{Name: "prod/web", ImageID: "sha256:k", Pod: true, RuntimeIDs: []string{"c1", "c2"}},
	}}, warns: []string{"note du nœud"}}
	m := &Runtimes{Parts: []Runtime{dk, k3s}}
	cs, err := m.Containers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range cs {
		names = append(names, c.Name)
	}
	if len(cs) != 2 || cs[0].Name != "nginx" || cs[1].Name != "prod/web" {
		t.Fatalf("conteneurs gardés : %v", names)
	}
	if _, err := m.SaveImage(ctx, "sha256:pause", t.TempDir()); err == nil {
		t.Fatal("l'image d'un conteneur cédé ne doit plus être exportée")
	}

	// Les avertissements des moteurs vont au rapport ; un moteur muet le dit pour tous.
	iv := Inventorier{Runtime: m, SkipHost: true, TmpDir: t.TempDir()}
	none := func(context.Context, []string) ([]string, error) { return nil, nil }
	r, err := iv.Build(ctx, none)
	if err != nil || !r.DockerOK || len(r.Warnings) != 1 || r.Warnings[0] != "note du nœud" {
		t.Fatalf("rapport : %+v %v", r.Warnings, err)
	}
	iv.Runtime = &Runtimes{Parts: []Runtime{dk, failingRuntime{}}}
	r, err = iv.Build(ctx, none)
	if err != nil || r.DockerOK || len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "Docker compris") {
		t.Fatalf("moteur muet : %+v %v", r.Warnings, err)
	}
}
