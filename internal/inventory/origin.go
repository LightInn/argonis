package inventory

import (
	"archive/tar"
	"encoding/json"
	"errors"
	"io"
	"path"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"github.com/LightInn/argonis/internal/relevance"
)

// Étiquettes OCI qui disent d'où une image est construite (spécification des annotations OCI,
// posées par docker/build-push-action, ko, Buildpacks, ou un LABEL du Dockerfile).
const (
	LabelSource   = "org.opencontainers.image.source"   // le dépôt du code
	LabelRevision = "org.opencontainers.image.revision" // le commit construit
)

// ImageConfig : ce que la configuration d'une image exportée (archive de docker save) dit
// d'elle : d'où elle est construite et la version du logiciel qu'elle livre (étiquettes OCI,
// voir ResolveMainVersion), et ce qu'elle lance par défaut.
type ImageConfig struct {
	Source, Revision, Version string
	Entrypoint, Cmd           []string
	WorkDir                   string
}

// ReadImageConfig lit la configuration d'une image exportée. Vide si elle est illisible
// (l'inventaire de ses paquets n'en dépend pas).
func ReadImageConfig(tarPath string) ImageConfig {
	img, err := tarball.ImageFromPath(tarPath, nil)
	if err != nil {
		return ImageConfig{}
	}
	cfg, err := img.ConfigFile()
	if err != nil || cfg == nil {
		return ImageConfig{}
	}
	l := cfg.Config.Labels
	return ImageConfig{
		Source: l[LabelSource], Revision: l[LabelRevision], Version: l[LabelVersion],
		Entrypoint: cfg.Config.Entrypoint, Cmd: cfg.Config.Cmd, WorkDir: cfg.Config.WorkingDir,
	}
}

// ImageOrigin lit le dépôt et le commit d'où une image exportée est construite, et la version
// du logiciel qu'elle livre.
func ImageOrigin(tarPath string) (source, revision, version string) {
	c := ReadImageConfig(tarPath)
	return c.Source, c.Revision, c.Version
}

// maxScripts borne les scripts gardés d'un package.json (et chacun à 500 caractères).
const maxScripts = 64

// ImageScripts lit les scripts du package.json du dossier de travail de l'image (WORKDIR),
// ceux qu'appelle « npm start ». La couche la plus haute qui le contient (ou l'efface) décide ;
// nil s'il n'y en a pas, ou s'il est illisible. Les couches sont lues du haut vers le bas, et la
// lecture s'arrête à la première qui en dit quelque chose.
func ImageScripts(tarPath, workDir string) map[string]string {
	if workDir == "" {
		workDir = "/"
	}
	want := strings.TrimPrefix(path.Join(workDir, "package.json"), "/")
	img, err := tarball.ImageFromPath(tarPath, nil)
	if err != nil {
		return nil
	}
	layers, err := img.Layers()
	if err != nil {
		return nil
	}
	for i := len(layers) - 1; i >= 0; i-- {
		b, found, err := fileInLayer(layers[i], want)
		if err != nil || found {
			return scriptsOf(b)
		}
	}
	return nil
}

// fileInLayer cherche un fichier dans une couche : son contenu, ou found vrai et b nil s'il y
// est effacé (fichier « .wh. », dossier opaque).
func fileInLayer(l v1.Layer, want string) (b []byte, found bool, err error) {
	rc, err := l.Uncompressed()
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = rc.Close() }()
	dir, base := path.Split(want)
	tr := tar.NewReader(rc)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, err
		}
		name := strings.TrimPrefix(path.Clean("/"+h.Name), "/")
		switch name {
		case want:
			if h.Typeflag != tar.TypeReg || h.Size > maxManifest {
				return nil, true, nil
			}
			b, err := io.ReadAll(io.LimitReader(tr, maxManifest))
			return b, true, err
		case dir + ".wh." + base, dir + ".wh..wh..opq":
			return nil, true, nil
		}
	}
}

// scriptsOf : les scripts d'un package.json, bornés et sans leurs secrets. Le masque passe avant la
// coupe : une adresse coupée avant son « @ » ne serait plus reconnue.
func scriptsOf(b []byte) map[string]string {
	var m struct {
		Scripts map[string]string `json:"scripts"`
	}
	if b == nil || json.Unmarshal(b, &m) != nil || len(m.Scripts) == 0 {
		return nil
	}
	out := make(map[string]string, min(len(m.Scripts), maxScripts))
	for k, v := range m.Scripts {
		if len(out) == maxScripts {
			break
		}
		v = relevance.MaskText(v)
		if len(v) > 500 {
			v = v[:500]
		}
		out[k] = v
	}
	return out
}
