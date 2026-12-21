package report

import (
	"net/url"
	"strings"
)

// SourceVersion : la version à comparer aux avis d'un paquet Debian ou Ubuntu, celle de son
// paquet source. Un paquet binaire peut en porter une autre : les bibliothèques que construit
// samba (« 2:0.16.2+samba4.22.11+dfsg-0+deb13u3 » pour tevent), login et bsdutils
// d'util-linux, gcc de gcc-defaults (« 4:14.2.0-1 » pour la source 1.220), ou une
// reconstruction (« +b1 »). Les avis d'OSV et le suivi de sécurité de Debian portent sur le
// paquet source et sa version, que dpkg donne dans « Source: samba (2:4.22.11+dfsg-0+deb13u3) »
// et que la PURL garde (qualificatif sourceversion). Toute autre PURL, ou sans ce qualificatif
// (binaire de même version que sa source) : version inchangée.
func SourceVersion(version, purl string) string {
	if !strings.HasPrefix(purl, "pkg:deb/") {
		return version
	}
	_, query, ok := strings.Cut(purl, "?")
	if !ok {
		return version
	}
	query, _, _ = strings.Cut(query, "#")
	// Décodage de chemin, pas de formulaire : un « + » brut reste un « + » (version Debian).
	for kv := range strings.SplitSeq(query, "&") {
		k, v, _ := strings.Cut(kv, "=")
		if k != "sourceversion" {
			continue
		}
		if v, err := url.PathUnescape(v); err == nil && v != "" {
			return v
		}
	}
	return version
}
