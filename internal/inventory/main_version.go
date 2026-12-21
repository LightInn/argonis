package inventory

import (
	"regexp"
	"strings"

	"github.com/LightInn/argonis/internal/relevance"
)

// LabelVersion : étiquette OCI de la version du logiciel livré par l'image.
const LabelVersion = "org.opencontainers.image.version"

// ResolveMainVersion donne sa vraie version au module principal d'un binaire Go compilé sans
// version (« (devel) ») quand l'image est celle de ce module : son étiquette OCI
// org.opencontainers.image.version, sinon le tag de l'image (issue 39 : Grafana, livré en
// grafana/grafana:14.5.1, se disait « (devel) » et chaque faille passée paraissait présente).
//
// L'image est celle du module quand son étiquette org.opencontainers.image.source nomme son
// dépôt, ou quand son nom finit comme le chemin du module (grafana/grafana et
// github.com/grafana/grafana). Une image qui embarque d'autres binaires ne leur prête pas sa
// version. Sans version lisible, le module reste « (devel) » : ses failles sont masquées, à
// vérifier (relevance.UnknownVersion). La version du chart Helm n'est pas celle du logiciel.
// Limite : une image reconstruite sous une numérotation maison (plateforme/grafana:1.0.4)
// prête ce numéro au module ; l'étiquette OCI de version, posée au build, passe avant.
func ResolveMainVersion(pkgs []Package, image, source, label string) {
	v := releaseVersion(label)
	if v == "" {
		v = releaseVersion(imageTag(image))
	}
	if v == "" {
		return
	}
	for i := range pkgs {
		p := &pkgs[i]
		if p.Main && relevance.UnknownVersion(p.Ecosystem, p.Version) && imageOfModule(p.Name, image, source) {
			p.Version = v
		}
	}
}

// releaseVersion : « 14.5.1 » d'un tag ou d'une étiquette de version (« v14.5.1 »,
// « 14.5.1-ubuntu », variante de l'image retirée ; « 14.5.0-rc1 », préversion gardée). "" :
// pas une version (« latest », « 14 »).
func releaseVersion(s string) string {
	m := reRelease.FindStringSubmatch(s)
	if m == nil {
		return ""
	}
	if rePre.MatchString(m[2]) {
		return m[1] + "-" + m[2]
	}
	return m[1]
}

var (
	reRelease = regexp.MustCompile(`^v?(\d+\.\d+\.\d+)(?:[-+]([0-9A-Za-z.-]+))?$`)
	rePre     = regexp.MustCompile(`^(?i)(rc|alpha|beta|pre|preview|dev)[.-]?\d*$`)
	reMajor   = regexp.MustCompile(`^v\d+$`)
)

// imageTag : le tag d'une référence d'image ("" : aucun). Une référence épinglée par condensat
// garde son tag (« grafana/grafana:8.3.0@sha256:… », la forme de Renovate) ; le condensat seul
// n'en a pas.
func imageTag(image string) string {
	image, _, _ = strings.Cut(image, "@")
	last := image[strings.LastIndex(image, "/")+1:]
	_, tag, ok := strings.Cut(last, ":")
	if !ok {
		return ""
	}
	return tag
}

// imageOfModule : l'image livre ce module (voir ResolveMainVersion).
func imageOfModule(module, image, source string) bool {
	mod := strings.ToLower(module)
	if src := repoPath(source); src != "" && (mod == src || strings.HasPrefix(mod, src+"/")) {
		return true
	}
	repo := strings.ToLower(image)
	if i := strings.IndexAny(repo, "@"); i >= 0 {
		repo = repo[:i]
	}
	repo = repo[strings.LastIndex(repo, "/")+1:]
	repo, _, _ = strings.Cut(repo, ":")
	parts := strings.Split(mod, "/")
	if len(parts) > 1 && reMajor.MatchString(parts[len(parts)-1]) {
		parts = parts[:len(parts)-1]
	}
	return repo != "" && repo == parts[len(parts)-1]
}

// repoPath : « github.com/grafana/grafana » d'une adresse de dépôt (https, .git, git@…:).
func repoPath(source string) string {
	s := strings.ToLower(strings.TrimSpace(source))
	for _, p := range []string{"git+", "https://", "http://", "ssh://", "git@"} {
		s = strings.TrimPrefix(s, p)
	}
	s = strings.Replace(s, ":", "/", 1)
	return strings.TrimSuffix(strings.TrimSuffix(s, "/"), ".git")
}
