package relevance

// GoDevel : la version que Go donne au module principal d'un binaire compilé sans version
// (debug.BuildInfo) : l'absence de version, pas une version.
const GoDevel = "(devel)"

// UnknownVersion : la version d'un module Go n'en est pas une (« (devel) » ; l'inventaire y range
// aussi la version vide, voir inventory.Normalize). Comparée aux
// versions corrigées, elle se range avant toutes : chaque faille passée du module paraissait
// présente (issue 39). Une pseudo-version (« 0.0.0-20220722155217-630584e8d5aa ») est une vraie
// version, antérieure à la première étiquette : celle d'une dépendance se compare ; celle du
// module principal, construit sans aucune étiquette atteignable, l'inventaire la note GoDevel.
func UnknownVersion(eco, version string) bool {
	return eco == "Go" && version == GoDevel
}

// versionUnknown : la version installée n'a pas pu être comparée aux versions corrigées. Le
// constat est masqué avec sa raison, même exploité (KEV) : rien ne dit que cette version est
// touchée, et il n'a pas à sortir urgent. Il reste à vérifier à la main.
func (as *assessment) versionUnknown(in Input) {
	if !UnknownVersion(in.Ecosystem, in.Version) {
		return
	}
	as.detectedUnlikely = append(as.detectedUnlikely, Reason{
		"version_unknown",
		"Version non déterminée (« " + GoDevel + " ») : pas comparée aux versions corrigées, à vérifier.",
		Detected,
	})
}
