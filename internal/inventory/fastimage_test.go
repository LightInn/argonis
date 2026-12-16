package inventory

import (
	"bytes"
	"io"
	"path/filepath"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// Les DiffID lus dans la configuration et le contenu décompressé par klauspost
// doivent être ceux que go-containerregistry calcule en décompressant la couche.
func TestFastImageMatchesSlowPath(t *testing.T) {
	img := empty.Image
	for _, files := range []map[string]string{
		{"etc/os-release": osRelease},
		{"var/lib/dpkg/status": dpkgStatus},
	} {
		data := layer(t, files)
		l, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil })
		if err != nil {
			t.Fatal(err)
		}
		if img, err = mutate.AppendLayers(img, l); err != nil {
			t.Fatal(err)
		}
	}
	tag, _ := name.NewTag("argonis/test:1")
	path := filepath.Join(t.TempDir(), "img.tar")
	if err := tarball.WriteToFile(path, tag, img); err != nil {
		t.Fatal(err)
	}
	slow, err := tarball.ImageFromPath(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	fast, err := openFastImage(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := fast.(*fastImage); !ok {
		t.Fatalf("chemin rapide non pris: %T", fast)
	}
	sl, _ := slow.Layers()
	fl, _ := fast.Layers()
	if len(sl) != 2 || len(fl) != 2 {
		t.Fatalf("couches: %d / %d", len(sl), len(fl))
	}
	for i := range sl {
		want, _ := sl[i].DiffID()
		got, _ := fl[i].DiffID()
		if want != got {
			t.Fatalf("couche %d: DiffID %s, attendu %s", i, got, want)
		}
		a := readAll(t, sl[i].Uncompressed)
		b := readAll(t, fl[i].Uncompressed)
		if !bytes.Equal(a, b) {
			t.Fatalf("couche %d: contenu décompressé différent", i)
		}
	}
}

func readAll(t *testing.T, open func() (io.ReadCloser, error)) []byte {
	t.Helper()
	rc, err := open()
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
