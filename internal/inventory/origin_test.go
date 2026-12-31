package inventory

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// layerOf : une couche faite de ces fichiers.
func layerOf(t *testing.T, files map[string]string) v1.Layer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, n := range slices.Sorted(maps.Keys(files)) {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(files[n])); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	l, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil })
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// writeImage exporte une image faite de ces couches et de cette configuration (docker save).
func writeImage(t *testing.T, cfg v1.Config, layers ...v1.Layer) string {
	t.Helper()
	img, err := mutate.AppendLayers(empty.Image, layers...)
	if err != nil {
		t.Fatal(err)
	}
	cf, err := img.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	cf = cf.DeepCopy()
	cf.Config = cfg
	if img, err = mutate.ConfigFile(img, cf); err != nil {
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

// Les étiquettes OCI d'une image exportée disent d'où elle est construite ; sa configuration,
// ce qu'elle lance.
func TestImageOrigin(t *testing.T) {
	p := writeImage(t, v1.Config{
		Labels:     map[string]string{LabelSource: "https://forge.exemple.fr/paiement/api", LabelRevision: "0123abc", LabelVersion: "14.5.1", "autre": "x"},
		Entrypoint: []string{"docker-entrypoint.sh"}, Cmd: []string{"npm", "start"}, WorkingDir: "/app",
	})
	if src, rev, v := ImageOrigin(p); src != "https://forge.exemple.fr/paiement/api" || rev != "0123abc" || v != "14.5.1" {
		t.Errorf("origine : %q %q %q", src, rev, v)
	}
	c := ReadImageConfig(p)
	if !slices.Equal(c.Entrypoint, []string{"docker-entrypoint.sh"}) || !slices.Equal(c.Cmd, []string{"npm", "start"}) || c.WorkDir != "/app" {
		t.Errorf("configuration : %+v", c)
	}
	if src, rev, v := ImageOrigin(filepath.Join(t.TempDir(), "absent.tar")); src != "" || rev != "" || v != "" {
		t.Errorf("archive absente : %q %q %q", src, rev, v)
	}
}

// Issue 40 : les scripts du package.json du dossier de travail, lus dans la couche la plus
// haute qui en dit quelque chose.
func TestImageScripts(t *testing.T) {
	base := layerOf(t, map[string]string{"app/package.json": `{"scripts":{"start":"vite --host"}}`, "app/README": "x"})
	top := layerOf(t, map[string]string{"app/package.json": `{"scripts":{"start":"strapi start","develop":"strapi develop"}}`})
	p := writeImage(t, v1.Config{WorkingDir: "/app"}, base, top, layerOf(t, map[string]string{"etc/hostname": "x"}))
	if got := ImageScripts(p, "/app"); got["start"] != "strapi start" || got["develop"] != "strapi develop" {
		t.Errorf("scripts : %v", got)
	}
	gone := writeImage(t, v1.Config{}, base, layerOf(t, map[string]string{"app/.wh.package.json": ""}))
	if got := ImageScripts(gone, "/app"); got != nil {
		t.Errorf("effacé : %v", got)
	}
	if got := ImageScripts(p, "/srv"); got != nil {
		t.Errorf("autre dossier : %v", got)
	}
}

// Le masque passe avant la coupe : une adresse à cheval sur la limite ne laisse pas un bout de mot de passe.
func TestScriptsMaskedBeforeCut(t *testing.T) {
	line := "node " + strings.Repeat("x", 470) + " --db postgres://app:valeur-secrete@db/app"
	b, err := json.Marshal(map[string]any{"scripts": map[string]string{"start": line}})
	if err != nil {
		t.Fatal(err)
	}
	got := scriptsOf(b)["start"]
	if len(got) != 500 || strings.Contains(got, "valeur") || !strings.Contains(got, "postgres://***") {
		t.Errorf("script : %d caractères, fin %q", len(got), got[max(0, len(got)-40):])
	}
}
