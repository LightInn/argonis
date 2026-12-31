package inventory

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/osv-scalibr/extractor"
)

const osRelease = "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\nID=debian\n"

const dpkgStatus = `Package: libssl3
Status: install ok installed
Priority: optional
Architecture: amd64
Source: openssl
Version: 3.0.11-1~deb12u2
Description: Secure Sockets Layer toolkit

Package: curl
Status: install ok installed
Architecture: amd64
Version: 7.88.1-10+deb12u5
Description: command line tool for transferring data with URL syntax

`

const packageLock = `{
  "name": "app", "version": "1.0.0", "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0", "dependencies": {"lodash": "^4.17.15"}},
    "node_modules/lodash": {"version": "4.17.15", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"}
  }
}`

func has(pkgs []Package, eco, pkg, version string) bool {
	for _, p := range pkgs {
		if p.Ecosystem == eco && p.Name == pkg && p.Version == version {
			return true
		}
	}
	return false
}

func TestScanHost(t *testing.T) {
	root := t.TempDir()
	for path, content := range map[string]string{
		"etc/os-release":       osRelease,
		"var/lib/dpkg/status":  dpkgStatus,
		"srv/app/package.json": "{}", // hors des chemins de paquets système : ignoré
	} {
		p := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pkgs, err := ScanHost(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	// Le nom OSV d'un paquet binaire Debian est son paquet source.
	if !has(pkgs, "Debian:12", "openssl", "3.0.11-1~deb12u2") || !has(pkgs, "Debian:12", "curl", "7.88.1-10+deb12u5") {
		t.Fatalf("paquets inattendus: %+v", pkgs)
	}
}

func layer(tb testing.TB, files map[string]string) []byte {
	tb.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	dirs := map[string]bool{}
	for path, content := range files {
		for d := filepath.Dir(path); d != "." && !dirs[d]; d = filepath.Dir(d) {
			dirs[d] = true
			if err := tw.WriteHeader(&tar.Header{Name: d + "/", Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
				tb.Fatal(err)
			}
		}
		if err := tw.WriteHeader(&tar.Header{Name: path, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(content))}); err != nil {
			tb.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			tb.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		tb.Fatal(err)
	}
	return buf.Bytes()
}

func TestScanImageTarball(t *testing.T) {
	data := layer(t, map[string]string{
		"etc/os-release":        osRelease,
		"var/lib/dpkg/status":   dpkgStatus,
		"app/package-lock.json": packageLock,
	})
	l, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil })
	if err != nil {
		t.Fatal(err)
	}
	img, err := mutate.AppendLayers(empty.Image, l)
	if err != nil {
		t.Fatal(err)
	}
	tag, _ := name.NewTag("argonis/test:1")
	path := filepath.Join(t.TempDir(), "img.tar")
	if err := tarball.WriteToFile(path, tag, img); err != nil {
		t.Fatal(err)
	}
	pkgs, err := ScanImageTarball(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	if !has(pkgs, "Debian:12", "openssl", "3.0.11-1~deb12u2") || !has(pkgs, "npm", "lodash", "4.17.15") {
		t.Fatalf("paquets inattendus: %+v", pkgs)
	}
}

// Les ARG du Dockerfile, que Docker recopie devant chaque RUN, ne suivent pas le paquet.
func TestNormalizeDropsBuildArgs(t *testing.T) {
	layer := func(cmd string) *extractor.LayerMetadata { return &extractor.LayerMetadata{Command: cmd} }
	got := Normalize([]*extractor.Package{
		{Name: "a", Version: "1", PURLType: "npm", LayerMetadata: layer("RUN |1 JETON=valeur-secrete /bin/sh -c apt-get install -y perl # buildkit")},
		{Name: "b", Version: "1", PURLType: "npm", LayerMetadata: layer("RUN |1 JETON=valeur-secrete /bin/sh -c npm ci # buildkit")},
	})
	want := map[string]string{"a": "/bin/sh -c apt-get install -y perl # buildkit", "b": ""}
	if len(got) != len(want) {
		t.Fatalf("%d paquets, attendu %d", len(got), len(want))
	}
	for _, p := range got {
		if p.LayerCmd != want[p.Name] {
			t.Errorf("%s : %q, attendu %q", p.Name, p.LayerCmd, want[p.Name])
		}
	}
}
