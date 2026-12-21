package store

import (
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/LightInn/argonis/internal/relevance"
)

// Le geste d'une version non déterminée (ActVersion), un par image (ou machine).
//
// Le module principal d'un binaire Go compilé sans version (« (devel) ») n'est comparé à aucune
// version corrigée : ses failles sont masquées, raison version_unknown, même exploitées (issue
// 39). Le masquage ne doit pas être muet : « Grafana : version non déterminée, 12 failles non
// évaluées dont 3 exploitées ailleurs », avec la parade (étiquette OCI de version au build, ou
// tag de version). Geste d'entretien, jamais urgent : il ne corrige rien, et rien ne dit que
// cette version est touchée. Ces failles ne vont dans aucun autre geste : « monter (devel) →
// 7.5.11 » n'a pas de sens.

// ActVersion : version d'un logiciel non déterminée, ses failles non évaluées (version_actions.go).
const ActVersion = "version"

// ActionVersion : ce que dit un geste ActVersion.
type ActionVersion struct {
	Modules   []string // modules Go sans version, triés
	Binaries  []string // leurs binaires, triés
	Vulns     int      // failles non évaluées
	Exploited int      // dont exploitées en vrai (KEV), ailleurs : ici, rien ne le dit
	Host      bool     // binaire de la machine, pas d'une image : sa version ne se lit nulle part ailleurs

	seen map[string]bool // failles comptées (x.vulns les compterait corrigées)
}

// unknownVersion range sous son geste un constat dont la version n'a pas été déterminée ; faux
// pour tout autre constat. Appelé par gather, pour chaque constat ni écarté ni inutilisé.
func unknownVersion(acc map[string]*actAcc, f *Finding) bool {
	if !relevance.UnknownVersion(f.Ecosystem, f.Version) {
		return false
	}
	where := NormImage(f.Image)
	host := where == ""
	if host {
		where = "target:" + f.TargetID
	}
	key := ActVersion + "|" + where
	x := acc[key]
	if x == nil {
		x = &actAcc{
			a:     Action{ID: key, Kind: ActVersion, Ecosystem: f.Ecosystem, Version: &ActionVersion{Host: host, seen: map[string]bool{}}},
			vulns: map[string]bool{}, targets: map[string]bool{}, replicas: map[string]int{}, via: map[string]int{},
			ecos: map[string]bool{}, pkgs: map[string]bool{}, managers: map[string]bool{},
		}
		acc[key] = x
	}
	v := x.a.Version
	if !slices.Contains(v.Modules, f.Package) {
		v.Modules = append(v.Modules, f.Package)
	}
	for _, l := range f.Locations {
		if !slices.Contains(v.Binaries, l) {
			v.Binaries = append(v.Binaries, l)
		}
	}
	if !v.seen[f.VulnID] {
		v.seen[f.VulnID] = true
		v.Vulns++
		if f.KEV {
			v.Exploited++
		}
	}
	if !x.targets[f.TargetID] {
		x.targets[f.TargetID] = true
		x.a.Targets = append(x.a.Targets, ActionTarget{ID: f.TargetID, Name: displayTarget(f), Node: f.Node, Cluster: ClusterOf(f.Deploy)})
		if p := projectOf(f); x.a.Project == "" {
			x.a.Project = p
		} else if p != x.a.Project && !slices.Contains(x.a.memberProjects, p) {
			x.a.memberProjects = append(x.a.memberProjects, p)
		}
	}
	return true
}

// versionSteps : le titre et les étapes du geste.
func versionSteps(a *Action) []string {
	v := a.Version
	if v == nil {
		return nil
	}
	slices.Sort(v.Modules)
	slices.Sort(v.Binaries)
	exploited := ""
	if v.Exploited > 0 {
		exploited = " dont " + strconv.Itoa(v.Exploited) + pluralFr(v.Exploited, " exploitée", " exploitées") + " ailleurs"
	}
	a.Title = softwareName(v.Modules) + " : version non déterminée, " + failles(v.Vulns) + pluralFr(v.Vulns, " non évaluée", " non évaluées") + exploited
	return []string{
		"Le binaire (" + strings.Join(v.Binaries, ", ") + ") de " + strings.Join(v.Modules, ", ") + " ne dit pas sa version (« " + relevance.GoDevel + " ») : ses failles connues n'ont pas été comparées à la version installée. Elles sont masquées, avec la raison « version non déterminée » : rien ne dit qu'elle est touchée, rien ne dit qu'elle ne l'est pas.",
		readableStep(v),
		"En attendant, vérifier sa version à la main et la comparer aux versions corrigées de ses failles (page Failles, bruit compris).",
	}
}

// readableStep : comment rendre la version lisible. Argonis ne la lit que sur une image qui est
// celle du module (inventory.ResolveMainVersion) : une étiquette de version sur une image au nom
// maison ne suffit pas, il faut aussi celle du dépôt. Un binaire de la machine n'a pas d'image.
func readableStep(v *ActionVersion) string {
	if v.Host {
		return "Binaire installé sur la machine, hors d'une image : Argonis lit la version que porte le binaire, construit avec Go 1.24 ou plus depuis une étiquette git, ou installé par go install module@vX.Y.Z. Sinon (Go plus ancien, paquet de distribution construit sans historique git), la vérifier à la main."
	}
	return "Au build de l'image, poser les étiquettes org.opencontainers.image.version et org.opencontainers.image.source (le dépôt du module : " + strings.Join(v.Modules, ", ") + ") ; ou nommer l'image comme le logiciel et la déployer sous un tag de version (14.5.1, pas latest ni main). Argonis lira alors cette version à sa prochaine analyse et comparera ses failles."
}

// softwareName : « Grafana » pour github.com/grafana/grafana (dernier élément du chemin, sans
// suffixe de version majeure) ; plusieurs modules : leurs noms, joints.
func softwareName(modules []string) string {
	names := make([]string, 0, len(modules))
	for _, m := range modules {
		parts := strings.Split(m, "/")
		n := parts[len(parts)-1]
		if len(parts) > 1 && len(n) > 1 && n[0] == 'v' && strings.Trim(n[1:], "0123456789") == "" {
			n = parts[len(parts)-2]
		}
		r, size := utf8.DecodeRuneInString(n)
		names = append(names, string(unicode.ToUpper(r))+n[size:])
	}
	return strings.Join(names, ", ")
}
