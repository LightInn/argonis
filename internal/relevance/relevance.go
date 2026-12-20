// Package relevance estime si une faille détectée concerne réellement une cible,
// indépendamment de sa gravité brute (CVSS).
//
// Une faille critique dans un outil de la couche de base d'une image (curl, perl, tar…)
// que l'application n'appelle jamais ne mérite pas la même attention qu'une faille
// moyenne dans une bibliothèque réellement chargée. Le résultat n'efface rien : il
// range chaque constat dans un niveau et dit pourquoi.
//
// Chaque raison porte sa base :
//   - "detected" : un fait observé (paquet Go absent du binaire, dépendance de
//     développement d'un lockfile, faille locale, exploitée en vrai, présente dans le binaire…) ;
//   - "assumed" : une hypothèse raisonnable (outil système de la couche de base,
//     fonctionnalité annexe d'une bibliothèque, probabilité d'exploitation très faible).
//     Elle ne s'applique jamais à une faille exploitée (KEV), ni à un paquet dont on a
//     vu le code chargé dans un binaire, ni, sur l'hôte, à une cible exposée ou à un
//     service qui écoute.
package relevance

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Niveaux de pertinence, du plus au moins pressant.
const (
	Relevant = "relevant" // à examiner
	Unlikely = "unlikely" // présent mais probablement hors d'atteinte
	Unused   = "unused"   // le code vulnérable n'est pas exécuté ici
)

// Levels liste les niveaux dans l'ordre d'affichage.
var Levels = []string{Relevant, Unlikely, Unused}

// Bases d'une raison.
const (
	Detected = "detected"
	Assumed  = "assumed"
)

// Label donne le libellé d'un niveau.
func Label(level string) string {
	switch level {
	case Unlikely:
		return "probablement non atteignable"
	case Unused:
		return "non utilisé"
	}
	return "pertinente"
}

// Valid indique un niveau connu.
func Valid(level string) bool { return level == Relevant || level == Unlikely || level == Unused }

// Noise indique un niveau masqué par défaut.
func Noise(level string) bool { return level == Unlikely || level == Unused }

// Rank trie les niveaux : 0 = le plus pressant.
func Rank(level string) int {
	switch level {
	case Relevant:
		return 0
	case Unlikely:
		return 1
	}
	return 2
}

// Reason explique un verdict.
type Reason struct {
	Code  string `json:"code"`
	Text  string `json:"text"`
	Basis string `json:"basis"` // detected ou assumed
}

// Result est le verdict pour un constat.
type Result struct {
	Level   string
	Reasons []Reason
}

// PkgFacts regroupe ce que le collecteur a observé sur le paquet.
type PkgFacts struct {
	DevOnly  bool     // tous les exemplaires viennent du groupe « dev » d'un lockfile
	LayerCmd string   // commande de la couche d'image qui a installé le paquet
	Reach    bool     // les packages Go liés dans le binaire ont été analysés
	Linked   []string // import paths de ce module liés dans le(s) binaire(s)
	// Binaries : paquets binaires réellement installés pour ce paquet source (qemu-utils
	// pour qemu), lus dans les PURL. nil : inconnu (une installation sans PURL suffit),
	// et rien n'est alors conclu sur les parties installées.
	Binaries []string
}

// Input décrit un constat.
type Input struct {
	Ecosystem string
	Package   string
	Version   string
	Locations []string
	Container bool // la cible est un conteneur (sinon l'hôte)
	// Stopped : le conteneur est arrêté (exited, dead, created) : rien ne s'exécute. Un
	// déploiement Coolify laisse l'ancien conteneur arrêté jusqu'au nettoyage, et un
	// conteneur de build (buildkit, helper) ne tourne que le temps d'un build.
	Stopped bool
	// NotBooted : ancien noyau resté installé (même source que celui qui tourne, autre
	// version). Rien ne s'exécute dessus tant que la machine ne démarre pas dessus.
	NotBooted bool
	// ThirdParty : la cible est un logiciel utilisé tel quel (image d'un éditeur). Ses
	// sous-dépendances ne se corrigent pas à la main : on attend une nouvelle version.
	ThirdParty bool
	// OtherPlatform : résultat déjà calculé de OtherPlatform pour cette faille (nil : calculé ici).
	OtherPlatform *bool
	// Disputed : résultat déjà calculé de Disputed pour cette faille (nil : calculé ici).
	Disputed *bool
	// Fixed : version corrigée publiée pour ce paquet ("" : aucun correctif).
	Fixed   string
	Exposed bool
	// ServicesKnown : les services de l'hôte qui écoutent ont été relevés ; Listening dit
	// alors si ce paquet en porte un (aucune hypothèse ne s'applique : il est atteignable).
	// Tant qu'ils ne le sont pas, tout paquet qui fournit d'ordinaire un démon (daemonSource)
	// est traité comme s'il écoutait.
	ServicesKnown bool
	Listening     bool
	KEV           bool
	EPSS          float64
	EPSSKnown     bool
	Published     time.Time
	Summary       string
	Details       string
	Vuln          Features
	Facts         PkgFacts
	Now           time.Time // 0 : maintenant
}

// Stopped indique un état de conteneur où rien ne s'exécute (Docker : exited, dead,
// created ; Kubernetes : terminated). Un conteneur en redémarrage ou en attente compte
// comme actif : il va repartir.
func Stopped(state string) bool {
	switch strings.ToLower(state) {
	case "exited", "dead", "created", "terminated":
		return true
	}
	return false
}

// IsOS indique un paquet du système (distribution) plutôt que d'une application.
func IsOS(ecosystem string) bool {
	base, _, _ := strings.Cut(ecosystem, ":")
	switch strings.ToLower(base) {
	case "debian", "ubuntu", "alpine", "rocky linux", "almalinux", "red hat", "suse", "opensuse", "arch", "wolfi", "chainguard", "mageia", "photon os", "azure linux", "bellsoft alpaquita", "minimos":
		return true
	}
	return false
}

// Assess calcule le niveau de pertinence d'un constat.
func Assess(in Input) Result {
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	os := IsOS(in.Ecosystem)
	var as assessment
	as.observe(in)
	as.disputedOrMissing(in)
	switch {
	case os && in.Container:
		as.assume(in, now)
	case os:
		as.assumeHost(in, now)
	}
	return as.verdict(in, os)
}

// assessment rassemble les raisons d'un constat : faits observés (detected), hypothèses
// (assumed), et raisons de le garder (positive).
type assessment struct {
	detectedUnused, detectedUnlikely, assumedUnused, assumedUnlikely, positive []Reason
	linked                                                                     bool // code Go vulnérable lié dans le binaire
}

// observe relève les faits observés.
func (as *assessment) observe(in Input) {
	as.goReach(in)
	if in.Facts.DevOnly {
		as.detectedUnlikely = append(as.detectedUnlikely, Reason{"dev_only", "Dépendance de développement uniquement (groupe « dev » du lockfile) : absente de l'application en production.", Detected})
	}
	if where, ok := toolingLocation(in.Locations); ok {
		as.detectedUnlikely = append(as.detectedUnlikely, Reason{"tooling_location", "Embarqué dans " + where + " : outil de build de l'image, pas du code de l'application.", Detected})
	}
	if in.Container && (in.Vuln.AV == "L" || in.Vuln.AV == "P") && !in.KEV {
		as.detectedUnlikely = append(as.detectedUnlikely, Reason{"local_only", "Exploitation locale uniquement (vecteur CVSS AV:" + in.Vuln.AV + ") : exige déjà un accès au conteneur.", Detected})
	}
	if !in.KEV && slices.Contains(in.Vuln.Minor, in.Ecosystem) {
		distro, _, _ := strings.Cut(in.Ecosystem, ":")
		as.detectedUnlikely = append(as.detectedUnlikely, Reason{"distro_unimportant", "L'équipe sécurité de " + distro + " classe cette faille « sans importance » pour ce paquet : sans effet de sécurité tel que la distribution le construit, elle ne sera pas corrigée.", Detected})
	}
	if in.NotBooted {
		as.detectedUnused = append(as.detectedUnused, Reason{"kernel_not_booted", "Noyau installé mais pas démarré : ses failles ne comptent pas tant que la machine ne démarre pas dessus (le noyau en cours est à jour ou en attente de redémarrage).", Detected})
	}
	if in.Stopped {
		as.detectedUnused = append(as.detectedUnused, Reason{"stopped", "Conteneur arrêté : rien ne s'exécute. Ses failles comptent à nouveau s'il redémarre.", Detected})
	}
	other := in.OtherPlatform
	if other == nil {
		o := OtherPlatform(in.Summary, in.Details)
		other = &o
	}
	if *other {
		as.detectedUnused = append(as.detectedUnused, Reason{"other_platform", "Ne concerne qu'une autre plateforme (Windows ou macOS) que ce système Linux.", Detected})
	}
}

// disputedOrMissing relève les faits qui écartent une faille non exploitée : contestée,
// ou visant une partie du paquet source qui n'est pas installée.
func (as *assessment) disputedOrMissing(in Input) {
	if in.KEV {
		return
	}
	disputed := in.Disputed
	if disputed == nil {
		d := Disputed(in.Summary, in.Details)
		disputed = &d
	}
	if *disputed {
		as.detectedUnlikely = append(as.detectedUnlikely, Reason{"disputed", "Faille contestée (« disputed ») : l'éditeur ou les mainteneurs du logiciel considèrent que ce n'en est pas une, ou qu'elle n'a pas d'effet de sécurité réel.", Detected})
	}
	as.surface(in)
}

// surface : la partie du paquet source qui porte la faille est-elle installée ? On ne le
// dit que pour les paquets sources listés dans surfaceRules et quand on connaît tous les
// paquets binaires installés.
func (as *assessment) surface(in Input) {
	if in.Facts.Binaries == nil || !hasSurfaceRule(in.Ecosystem, in.Package) {
		return
	}
	if part, ok := surfaceMissing(in.Package, in.Facts.Binaries, in.Summary+" "+in.Details); ok {
		as.detectedUnused = append(as.detectedUnused, Reason{"surface_not_installed", fmt.Sprintf(
			"%s (paquet source %s) : cette faille vise %s, qui n'est pas installé ici.", installedOnly(in.Facts.Binaries), in.Package, part), Detected})
	}
}

// installedOnly : « Seul qemu-utils est installé » ou « Seuls a, b sont installés ».
func installedOnly(bins []string) string {
	if len(bins) == 1 {
		return "Seul " + bins[0] + " est installé"
	}
	return "Seuls " + list(bins, 4) + " sont installés"
}

// goReach : pour un binaire Go analysé, le package vulnérable y est-il lié ?
func (as *assessment) goReach(in Input) {
	if in.Ecosystem != "Go" || !in.Facts.Reach {
		return
	}
	paths := in.Vuln.Imports[in.Package]
	if len(paths) == 0 {
		return
	}
	hit := intersect(paths, in.Facts.Linked)
	if len(hit) == 0 {
		as.detectedUnused = append(as.detectedUnused, Reason{"go_not_linked", fmt.Sprintf(
			"Le code vulnérable (%s) n'est pas lié dans le binaire : il a été écarté à la compilation.", list(paths, 3)), Detected})
		return
	}
	as.linked = true
	as.positive = append(as.positive, Reason{"go_linked", fmt.Sprintf("Le package vulnérable (%s) est lié dans le binaire.", list(hit, 3)), Detected})
}

// assume pose les hypothèses sur un paquet système dans un conteneur.
func (as *assessment) assume(in Input, now time.Time) {
	switch {
	case isKernel(in.Package):
		// Un fait, pas une hypothèse : même exploitée ailleurs, une faille du noyau ne
		// s'exécute pas depuis les fichiers d'un conteneur (il tourne sur le noyau de l'hôte).
		as.detectedUnused = append(as.detectedUnused, Reason{"kernel_in_container", "Fichiers du noyau dans un conteneur : le conteneur utilise le noyau de l'hôte, ceux-ci ne sont jamais exécutés.", Detected})
		return
	case explicitInstall(in.Facts.LayerCmd, in.Package):
		as.positive = append(as.positive, Reason{"explicit_install", "Installé explicitement par le Dockerfile (« " + clip(in.Facts.LayerCmd, 80) + " »).", Detected})
		return
	}
	if tool, ok := systemTool(in.Package); ok {
		as.assumedUnlikely = append(as.assumedUnlikely, Reason{"system_tool", fmt.Sprintf(
			"%s est un outil de la couche de base (%s) : l'application ne l'appelle normalement pas.", in.Package, tool), Assumed})
	}
	as.minorFeature(in)
	if in.EPSSKnown && in.EPSS < 0.01 && !in.KEV && !newCVE(in.Published, now) {
		as.assumedUnlikely = append(as.assumedUnlikely, Reason{"low_epss", fmt.Sprintf(
			"Probabilité d'exploitation très faible (EPSS %.2f %%) sur un paquet système que rien n'indique comme utilisé.", in.EPSS*100), Assumed})
	}
}

// minorFeature : la faille ne vise qu'une fonctionnalité annexe d'une bibliothèque très répandue.
func (as *assessment) minorFeature(in Input) {
	// Le texte de la faille (plusieurs Ko) n'est assemblé que pour les quelques paquets qui ont des règles.
	if !hasMinorFeatures(in.Package) {
		return
	}
	if feat, ok := minorFeature(in.Package, in.Summary+" "+in.Details); ok {
		as.assumedUnlikely = append(as.assumedUnlikely, Reason{"minor_feature", fmt.Sprintf(
			"Ne concerne que %s de %s, fonctionnalité annexe rarement utilisée par une application.", feat, in.Package), Assumed})
	}
}

// assumeHost pose les hypothèses sur un paquet système de l'hôte. Plus prudentes que dans
// un conteneur : sur une machine, un outil local (sudo, util-linux, pam) sert à élever ses
// droits, et ses failles comptent. Seules restent la fonctionnalité annexe et la faille
// sans correctif ni exploitation probable, jamais pour une cible exposée ni un service
// qui écoute.
func (as *assessment) assumeHost(in Input, now time.Time) {
	if in.Exposed || in.Listening {
		return
	}
	as.minorFeature(in)
	// Le noyau qui tourne (ou dont on ne sait pas s'il tourne) et un démon possible restent
	// à examiner même sans correctif : ce sont eux qu'un attaquant atteint.
	if (isKernel(in.Package) && !in.NotBooted) || (!in.ServicesKnown && daemonSource(in.Package)) {
		return
	}
	if in.Fixed == "" && in.EPSSKnown && in.EPSS < 0.01 && !in.KEV && !in.Published.IsZero() && !newCVE(in.Published, now) {
		as.assumedUnlikely = append(as.assumedUnlikely, Reason{"no_fix_low_epss", fmt.Sprintf(
			"Aucun correctif publié par la distribution et exploitation peu probable (EPSS %.2f %%, faille connue depuis plus de 30 jours) : rien à faire tant qu'il ne sort pas. Elle redevient pertinente dès qu'un correctif paraît.", in.EPSS*100), Assumed})
	}
}

// verdict retient le niveau le plus fort parmi les raisons qui restent ; toutes les raisons
// de bruit sont affichées, les faits observés d'abord.
func (as *assessment) verdict(in Input, os bool) Result {
	// Un paquet vu dans le binaire ou une faille exploitée en vrai ne tombe jamais
	// sur une simple hypothèse.
	if in.KEV {
		as.positive = append(as.positive, Reason{"kev", "Exploitée en vrai (catalogue KEV de la CISA).", Detected})
	}
	if in.KEV || as.linked {
		as.assumedUnused, as.assumedUnlikely = nil, nil
	}
	// Logiciel tiers : seule une exploitation avérée ou très probable justifie d'agir
	// avant la prochaine version de l'éditeur. Posé après les exceptions ci-dessus : même
	// un paquet vu dans le binaire n'est pas corrigeable par vous.
	if in.ThirdParty && !in.KEV && !(in.EPSSKnown && in.EPSS >= 0.1) {
		as.assumedUnlikely = append(as.assumedUnlikely, Reason{
			"third_party",
			"Logiciel utilisé tel quel : cette dépendance ne se corrige que par une nouvelle version de l'éditeur, à installer quand elle sort.", Assumed,
		})
	}
	if unused := slices.Concat(as.detectedUnused, as.assumedUnused); len(unused) > 0 {
		return Result{Unused, slices.Concat(unused, as.detectedUnlikely, as.assumedUnlikely)}
	}
	if unlikely := slices.Concat(as.detectedUnlikely, as.assumedUnlikely); len(unlikely) > 0 {
		return Result{Unlikely, unlikely}
	}
	return Result{Relevant, as.keepReasons(in, os)}
}

// keepReasons dit pourquoi un constat pertinent mérite qu'on s'y arrête.
func (as *assessment) keepReasons(in Input, os bool) []Reason {
	positive := as.positive
	if in.Exposed {
		positive = append(positive, Reason{"exposed", "La cible est joignable de l'extérieur.", Detected})
	}
	if in.EPSSKnown && in.EPSS >= 0.1 {
		positive = append(positive, Reason{"epss_high", fmt.Sprintf("Probabilité d'exploitation élevée (EPSS %.0f %%).", in.EPSS*100), Detected})
	}
	if !os && !in.Facts.DevOnly && len(positive) == 0 {
		positive = append(positive, Reason{"app_dependency", "Dépendance de l'application.", Assumed})
	}
	return positive
}

func intersect(a, b []string) []string {
	set := make(map[string]bool, len(b))
	for _, s := range b {
		set[s] = true
	}
	var out []string
	for _, s := range a {
		if set[s] {
			out = append(out, s)
		}
	}
	return out
}

func list(s []string, n int) string {
	if len(s) <= n {
		return strings.Join(s, ", ")
	}
	return strings.Join(s[:n], ", ") + fmt.Sprintf(" et %d autres", len(s)-n)
}

func clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func newCVE(published, now time.Time) bool {
	// Les scores EPSS d'une faille toute récente ne sont pas encore fiables.
	return !published.IsZero() && now.Sub(published) < 30*24*time.Hour
}

// explicitInstall est vrai si la commande de la couche installe le paquet par son nom.
func explicitInstall(cmd, pkg string) bool {
	if cmd == "" || pkg == "" {
		return false
	}
	c := strings.ToLower(cmd)
	if !installCmd.MatchString(c) {
		return false
	}
	re, err := regexp.Compile(`(^|[\s=:'"])` + regexp.QuoteMeta(strings.ToLower(pkg)) + `([\s=:'";\\]|$)`)
	return err == nil && re.MatchString(c)
}

var installCmd = regexp.MustCompile(`(apt-get|apt|apk|yum|dnf|microdnf|zypper|pacman)\s+(-\S+\s+)*(install|add|-s)`)

var platformRe = regexp.MustCompile(`(?i)\b(only|affects?|affecting|specific to)\b[^.]{0,40}\b(windows|macos|os x)\b|\b(on|in) (windows|macos)\b[^.]{0,20}\bonly\b|\bwindows[- ]only\b|\bmicrosoft windows\b`)

var unixRe = regexp.MustCompile(`(?i)\blinux\b|\bunix\b`)

// disputedRe : les marqueurs normalisés des fiches CVE, « ** DISPUTED ** » en tête et la
// note finale (« NOTE: the vendor disputes this… », « Note: This has been disputed by… »).
// Une mention ordinaire (« initially disputed but later confirmed ») ne compte pas.
var disputedRe = regexp.MustCompile(`\*\*\s*DISPUTED\s*\*\*|(?i:\bnote:[^.]{0,80}\bdisput(e|es|ed)\b)`)

// confirmedRe : la contestation a été levée depuis.
var confirmedRe = regexp.MustCompile(`(?i)\b(later|subsequently|since been|been) confirmed\b|\bno longer disputed\b`)

// Disputed indique une faille contestée par l'éditeur ou les mainteneurs, d'après les
// marqueurs des fiches CVE. Comme OtherPlatform, l'appelant le calcule une fois par faille.
func Disputed(summary, details string) bool {
	text := summary + " " + details
	return disputedRe.MatchString(text) && !confirmedRe.MatchString(text)
}

// OtherPlatform indique qu'une faille ne concerne que Windows ou macOS. Le résultat ne
// dépend que de la faille : l'appelant le calcule une fois par faille (Input.OtherPlatform),
// pas une fois par constat, car l'expression régulière parcourt tout le texte.
func OtherPlatform(summary, details string) bool {
	text := summary + " " + details
	if !platformRe.MatchString(text) {
		return false
	}
	// Une faille qui cite aussi Linux ne tombe pas dans ce cas.
	return !unixRe.MatchString(text)
}
