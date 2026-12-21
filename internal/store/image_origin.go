package store

import (
	"context"
	"regexp"
	"strings"
)

// D'où une image est construite : ses étiquettes OCI org.opencontainers.image.source (le dépôt)
// et org.opencontainers.image.revision (le commit), lues à l'inventaire de l'image et gardées avec
// sa source. Les gestes de reconstruction et de fin de support les disent pour chaque image, avec
// le dossier qui la porte (ActionBuild).

// SetImageOrigin enregistre le dépôt et le commit d'où l'image de la source est construite. Les
// valeurs viennent de l'image (et d'un secondaire) : une valeur qui ne ressemble pas à un dépôt ou
// à un commit est ignorée. Sans changement, rien n'est écrit.
func (s *Store) SetImageOrigin(ctx context.Context, source, origin, revision string) error {
	origin, revision = cleanOrigin(origin), cleanRevision(revision)
	res, err := s.exec(ctx, `UPDATE sources SET origin = ?, revision = ? WHERE id = ? AND (origin <> ? OR revision <> ?)`,
		origin, revision, source, origin, revision)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		s.TouchData(ctx)
	}
	return nil
}

// cleanOrigin : la source telle qu'écrite (« https://forge.exemple.fr/paiement/api »), "" si elle
// ne ressemble pas à l'adresse d'un dépôt (espace, caractère de contrôle, trop longue).
func cleanOrigin(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 300 || strings.ContainsAny(v, "\"<>\\") || strings.ContainsFunc(v, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return ""
	}
	if RepoWebURL(v) == "" {
		return ""
	}
	return v
}

// cleanRevision : un commit (chiffres hexadécimaux, ou une étiquette de version), "" sinon.
func cleanRevision(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 64 || strings.Trim(v, "0123456789abcdefABCDEFghijklmnopqrstuvwxyzGHIJKLMNOPQRSTUVWXYZ._-") != "" {
		return ""
	}
	return v
}

// RepoWebURL : l'adresse web (https) d'une source d'image : « https://hôte/chemin » pour une
// adresse http(s), ssh (« git@hôte:chemin ») ou nue (« hôte.tld/chemin ») ; "" sinon.
func RepoWebURL(s string) string {
	s = strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(s, "git@"):
		host, p, ok := strings.Cut(strings.TrimPrefix(s, "git@"), ":")
		if !ok {
			return ""
		}
		s = host + "/" + p
	case strings.HasPrefix(s, "https://"), strings.HasPrefix(s, "http://"), strings.HasPrefix(s, "git+https://"):
		s = s[strings.Index(s, "://")+3:]
	case strings.Contains(s, "://"):
		return "" // ftp, file, javascript… : pas une page à ouvrir
	}
	if at := strings.IndexByte(s, '@'); at >= 0 && at < strings.IndexByte(s+"/", '/') {
		s = s[at+1:] // identifiant dans l'adresse
	}
	s = strings.TrimSuffix(strings.TrimSuffix(s, "/"), ".git")
	host, p, ok := strings.Cut(s, "/")
	if !ok || p == "" || strings.HasPrefix(p, "/") || !repoHost.MatchString(host) {
		return ""
	}
	return "https://" + host + "/" + p
}

// repoHost : un nom d'hôte à points, et son port s'il en a un (« forge.exemple.fr:3000 ») ; pas
// « javascript:alert(1) » ni « https: », que le texte du geste montrerait comme un dépôt.
var repoHost = regexp.MustCompile(`^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+(:\d{1,5})?$`)

// RepoDisplay : la source d'une image comme on la lit, « forge.exemple.fr/paiement/api ».
func RepoDisplay(s string) string {
	return strings.TrimPrefix(RepoWebURL(s), "https://")
}
