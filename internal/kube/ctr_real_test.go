package kube

import (
	"archive/tar"
	"context"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// Essai contre un vrai containerd, lancé à la main (pas de privilèges : un containerd
// utilisateur suffit, voir docs/conception/essais-kubernetes.md) :
//
//	ARGONIS_TEST_CONTAINERD=/chemin/c.sock go test ./internal/kube -run TestCtrExportReal
//
// Il reproduit ce que le CRI laisse dans l'espace k8s.io après un pull : un index multi-
// architecture dont seul le contenu de l'architecture du nœud est présent, nommé par son tag et
// par son condensat (la référence que donne imageID). Ctr.Export doit en sortir une archive
// que tarball sait lire, celle de l'architecture demandée.
func TestCtrExportReal(t *testing.T) {
	sock := os.Getenv("ARGONIS_TEST_CONTAINERD")
	if sock == "" {
		t.Skip("ARGONIS_TEST_CONTAINERD non défini : essai réel sauté")
	}
	ctrBin := os.Getenv("ARGONIS_TEST_CTR")
	if ctrBin == "" {
		ctrBin = "ctr"
	}
	ctx := context.Background()
	amd, err := random.Image(256, 2)
	if err != nil {
		t.Fatal(err)
	}
	arm, err := random.Image(256, 2)
	if err != nil {
		t.Fatal(err)
	}
	idx := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: amd, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: arm, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}},
	)
	dir := t.TempDir()
	if _, err := layout.Write(filepath.Join(dir, "oci"), idx); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "src.tar")
	tarDir(t, filepath.Join(dir, "oci"), src)
	digest, err := idx.Digest()
	if err != nil {
		t.Fatal(err)
	}
	tag := "docker.io/library/argonis-essai:1"
	byDigest := "docker.io/library/argonis-essai@" + digest.String()
	run := func(args ...string) {
		t.Helper()
		out, err := exec.CommandContext(ctx, ctrBin, append([]string{"--address", sock, "--namespace", "k8s.io"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("ctr %s : %v : %s", strings.Join(args, " "), err, out)
		}
	}
	// Seule l'architecture du nœud est importée, comme après un pull du CRI.
	run("images", "import", "--platform", "linux/amd64", "--no-unpack", "--index-name", tag, src)
	// Le CRI nomme aussi l'image par son identifiant (« sha256:<config> ») : c'est l'imageID
	// d'une image importée sans dépôt (air-gap).
	cfg, err := amd.ConfigName()
	if err != nil {
		t.Fatal(err)
	}
	run("images", "tag", "--force", tag, byDigest)
	run("images", "tag", "--force", tag, cfg.String())
	t.Cleanup(func() {
		_ = exec.CommandContext(ctx, ctrBin, "--address", sock, "--namespace", "k8s.io", "images", "rm", tag, byDigest, cfg.String()).Run()
	})
	for _, imageID := range []string{"docker-pullable://" + byDigest, byDigest, cfg.String()} {
		t.Run(imageID, func(t *testing.T) { checkExport(ctx, t, ctrBin, sock, localRef(imageID), amd) })
	}
}

// checkExport exporte ref pour amd64 et vérifie que l'archive est l'image want, lisible.
func checkExport(ctx context.Context, t *testing.T, ctrBin, sock, ref string, want v1.Image) {
	t.Helper()
	x := &Ctr{Cmd: []string{ctrBin}, Socket: sock}
	out := filepath.Join(t.TempDir(), "export.tar")
	if err := x.Export(ctx, ref, "amd64", out); err != nil {
		t.Fatal(err)
	}
	img, err := tarball.ImageFromPath(out, nil)
	if err != nil {
		t.Fatalf("archive exportée illisible : %v", err)
	}
	got, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	wantD, _ := want.Digest()
	if got != wantD {
		t.Fatalf("image exportée %s, attendu celle d'amd64 %s", got, wantD)
	}
	layers, err := img.Layers()
	if err != nil || len(layers) != 2 {
		t.Fatalf("couches : %d %v", len(layers), err)
	}
	for _, l := range layers {
		rc, err := l.Uncompressed()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, rc); err != nil {
			t.Fatalf("couche illisible : %v", err)
		}
		_ = rc.Close()
	}
}

// tarDir archive le contenu de dir (chemins relatifs) dans dst.
func tarDir(t *testing.T, dir, dst string) {
	t.Helper()
	f, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }() // tw.Close a déjà écrit la fin de l'archive
	tw := tar.NewWriter(f)
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: filepath.ToSlash(rel), Mode: 0o644, Size: int64(len(b))}); err != nil {
			return err
		}
		_, err = tw.Write(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
}
