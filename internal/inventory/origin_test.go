package inventory

import (
	"path/filepath"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// Les étiquettes OCI d'une image exportée (docker save) disent d'où elle est construite.
func TestImageOrigin(t *testing.T) {
	cfg, err := empty.Image.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	cfg = cfg.DeepCopy()
	cfg.Config.Labels = map[string]string{LabelSource: "https://forge.exemple.fr/paiement/api", LabelRevision: "0123abc", "autre": "x"}
	img, err := mutate.ConfigFile(empty.Image, cfg)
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
	if src, rev := ImageOrigin(p); src != "https://forge.exemple.fr/paiement/api" || rev != "0123abc" {
		t.Errorf("origine : %q %q", src, rev)
	}
	if src, rev := ImageOrigin(filepath.Join(t.TempDir(), "absent.tar")); src != "" || rev != "" {
		t.Errorf("archive absente : %q %q", src, rev)
	}
}
