package inventory

import "github.com/google/go-containerregistry/pkg/v1/tarball"

// Étiquettes OCI qui disent d'où une image est construite (spécification des annotations OCI,
// posées par docker/build-push-action, ko, Buildpacks, ou un LABEL du Dockerfile).
const (
	LabelSource   = "org.opencontainers.image.source"   // le dépôt du code
	LabelRevision = "org.opencontainers.image.revision" // le commit construit
)

// ImageOrigin lit, dans la configuration d'une image exportée (archive de docker save), le dépôt
// et le commit d'où elle est construite, et la version du logiciel qu'elle livre (LabelVersion,
// voir ResolveMainVersion). Vides : étiquettes absentes, ou configuration illisible (l'inventaire
// de ses paquets n'en dépend pas).
func ImageOrigin(tarPath string) (source, revision, version string) {
	img, err := tarball.ImageFromPath(tarPath, nil)
	if err != nil {
		return "", "", ""
	}
	cfg, err := img.ConfigFile()
	if err != nil || cfg == nil {
		return "", "", ""
	}
	l := cfg.Config.Labels
	return l[LabelSource], l[LabelRevision], l[LabelVersion]
}
