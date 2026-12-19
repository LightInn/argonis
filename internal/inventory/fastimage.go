package inventory

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zstd"
)

// fastImage évite à SCALIBR de décompresser chaque couche trois fois.
//
// Pour une image `docker save` aux couches compressées, go-containerregistry
// calcule l'empreinte non compressée d'une couche (DiffID) en la décompressant
// entièrement, et SCALIBR la demande deux fois avant de décompresser une troisième
// fois pour lire les fichiers : deux tiers du CPU d'un scan partaient là. Les DiffID
// sont pourtant écrits dans la configuration de l'image (rootfs.diff_ids) : on les
// prend là. La décompression restante passe par klauspost/compress, environ deux fois
// plus rapide que compress/flate.
//
// Les DiffID ne servent ici qu'à nommer les couches (pas à vérifier un contenu
// téléchargé) : l'image vient du moteur local, qui les a déjà vérifiés.
type fastImage struct {
	v1.Image

	layers []v1.Layer
}

func openFastImage(tarPath string) (v1.Image, error) {
	img, err := tarball.ImageFromPath(tarPath, nil)
	if err != nil {
		return nil, err
	}
	cfg, _ := img.ConfigFile()
	if cfg == nil {
		return img, nil // sans configuration lisible : chemin d'origine
	}
	layers, err := img.Layers()
	if err != nil {
		return nil, err
	}
	if len(cfg.RootFS.DiffIDs) != len(layers) {
		return img, nil
	}
	out := make([]v1.Layer, len(layers))
	for i, l := range layers {
		out[i] = &fastLayer{Layer: l, diffID: cfg.RootFS.DiffIDs[i]}
	}
	return &fastImage{Image: img, layers: out}, nil
}

func (f *fastImage) Layers() ([]v1.Layer, error) { return f.layers, nil }

type fastLayer struct {
	v1.Layer

	diffID v1.Hash
}

func (l *fastLayer) DiffID() (v1.Hash, error) { return l.diffID, nil }

func (l *fastLayer) Uncompressed() (io.ReadCloser, error) {
	rc, err := l.Compressed()
	if err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(rc, 1<<20)
	magic, _ := br.Peek(4)
	switch {
	case bytes.HasPrefix(magic, []byte{0x1f, 0x8b}):
		zr, err := gzip.NewReader(br)
		if err != nil {
			rc.Close()
			return nil, fmt.Errorf("couche gzip: %w", err)
		}
		return readCloser{zr, func() error { return errors.Join(zr.Close(), rc.Close()) }}, nil
	case bytes.Equal(magic, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		zr, err := zstd.NewReader(br, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true))
		if err != nil {
			rc.Close()
			return nil, fmt.Errorf("couche zstd: %w", err)
		}
		return readCloser{zr, func() error { zr.Close(); return rc.Close() }}, nil
	default: // couche non compressée
		return readCloser{br, rc.Close}, nil
	}
}

type readCloser struct {
	io.Reader

	close func() error
}

func (r readCloser) Close() error { return r.close() }
