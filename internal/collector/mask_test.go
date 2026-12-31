package collector

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"github.com/LightInn/argonis/internal/docker"
	"github.com/LightInn/argonis/internal/report"
)

// Les secrets d'une commande ne quittent pas la machine : ni ceux du conteneur, ni ceux de son
// image (ENTRYPOINT, CMD, scripts du package.json).
func TestCommandSecretsStayOnTheMachine(t *testing.T) {
	c := docker.Container{
		Name: "cache", Image: "redis:7", ImageID: "sha256:0a1b2c", State: "running",
		Command: []string{"redis-server", "--requirepass", "valeur-secrete"}, Args: []string{"API_TOKEN=valeur-secrete"},
	}
	r := report.Report{Images: map[string]report.Inventory{}}
	(&Inventorier{}).containers(&r, []docker.Container{c})
	o := readImageOrigin(imageWithSecrets(t), c)
	if o.start == nil || len(o.start.Scripts) == 0 {
		t.Fatalf("commande de l'image non lue : %+v", o.start)
	}
	r.Images[c.ImageID] = report.Inventory{Start: o.start}

	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "valeur-secrete") {
		t.Errorf("secret dans le rapport : %s", b)
	}
	for _, want := range []string{"--requirepass", "API_TOKEN=***", "--auth-token=***", "DB_PASSWORD=*** vite --host"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("%q absent du rapport : %s", want, b)
		}
	}
}

// imageWithSecrets exporte une image dont la commande et un script portent un secret.
func imageWithSecrets(t *testing.T) string {
	t.Helper()
	manifest := []byte(`{"scripts":{"start":"DB_PASSWORD=valeur-secrete vite --host"}}`)
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "app/package.json", Mode: 0o644, Size: int64(len(manifest)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(manifest); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(buf.Bytes())), nil })
	if err != nil {
		t.Fatal(err)
	}
	img, err := mutate.AppendLayers(empty.Image, layer)
	if err != nil {
		t.Fatal(err)
	}
	img, err = mutate.Config(img, v1.Config{
		Entrypoint: []string{"npm", "start"}, Cmd: []string{"--", "--auth-token=valeur-secrete"}, WorkingDir: "/app",
	})
	if err != nil {
		t.Fatal(err)
	}
	tag, err := name.NewTag("registry.exemple.fr/paiement/api:1")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "api.tar")
	if err := tarball.WriteToFile(p, tag, img); err != nil {
		t.Fatal(err)
	}
	return p
}
