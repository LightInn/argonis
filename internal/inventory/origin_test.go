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
	cfg.Config.Labels = map[string]string{LabelSource: "https://forge.exemple.fr/paiement/api", LabelRevision: "0123abc", LabelVersion: "14.5.1", "autre": "x"}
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
	if src, rev, v := ImageOrigin(p); src != "https://forge.exemple.fr/paiement/api" || rev != "0123abc" || v != "14.5.1" {
		t.Errorf("origine : %q %q %q", src, rev, v)
	}
	if src, rev, v := ImageOrigin(filepath.Join(t.TempDir(), "absent.tar")); src != "" || rev != "" || v != "" {
		t.Errorf("archive absente : %q %q %q", src, rev, v)
	}
}
