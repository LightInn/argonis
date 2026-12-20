package collector

import (
	"context"
	"errors"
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
