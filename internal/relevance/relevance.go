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
	// Path : par où le paquet arrive dans son projet, d'après le lockfile (« strapi >
	// @vitejs/plugin-react > vite ») ; vide : inconnu, ou dépendance directe.
	Path string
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
	// ExposureUnsure : l'exposition n'est que supposée (port publié, aucune adresse publique lue,
	// geste « Vérifier ») ; la raison exposed est alors une hypothèse, pas un fait.
	ExposureUnsure bool
	// ServicesKnown : les services de l'hôte qui écoutent ont été relevés ; Listening dit
	// alors si ce paquet en porte un (aucune hypothèse ne s'applique : il est atteignable).
	// Tant qu'ils ne le sont pas, tout paquet qui fournit d'ordinaire un démon (daemonSource)
	// est traité comme s'il écoutait.
	ServicesKnown bool
	Listening     bool
	// Distro : décision de la distribution sur cette faille non corrigée (suivi de sécurité
	// de Debian), vide si elle n'en a pas pris.
	Distro Distro
	// Service : état du service de l'hôte que fournit ce paquet, quand il ne peut pas être
	// atteint du réseau : ServiceStopped (installé, arrêté) ou ServiceLoopback (n'écoute que
	// sur la boucle locale). Vide : pas un service, ou joignable, ou inconnu.
	Service string
	// ByCPE : la faille vise un serveur installé hors des paquets de la distribution (dépôt de
	// l'éditeur, installation à la main), rapproché par sa version dans les plages du NIST.
	ByCPE bool
	// Start : la commande que le conteneur exécute, scripts de package.json dépliés (voir
	// StartCommand) ; vide : inconnue, et rien n'est conclu sur ce qu'il lance.
	Start     string
	KEV       bool
	EPSS      float64
	EPSSKnown bool
	// Inherited : la CVE, portée en alias, dont l'exploitation vise un autre logiciel ("" : aucune).
	Inherited string
	// LiveNotice : une notice de correctif à chaud (LSN-…) : elle annonce un correctif du noyau.
	LiveNotice bool
	Published  time.Time
	Summary    string
	Details    string
	Vuln       Features
	Facts      PkgFacts
	Now        time.Time // 0 : maintenant
}

// Distro est la décision d'une distribution de ne pas corriger une faille, ou plus tard.
type Distro struct {
	Status string // ignored, end-of-life, postponed ou no-dsa (voir intel.DistroStatus)
	Note   string // raison donnée par la distribution, en anglais (« Minor issue »)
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
	case debian, ubuntu, "alpine", "rocky linux", "almalinux", "red hat", "suse", "opensuse", "arch", "wolfi", "chainguard", "mageia", "photon os", "azure linux", "bellsoft alpaquita", "minimos":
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
	as.surface(in)
	as.distroDecision(in)
	switch {
	case os && in.Container:
		as.assume(in, now)
	case os:
		as.assumeHost(in, now)
	}
	return as.verdict(in, os).inherited(in.Inherited)
}

// inherited dit d'où venait une exploitation qui ne compte pas ici. La raison no_context reste la
// dernière (voir NoContext).
func (r Result) inherited(cve string) Result {
	if cve == "" {
		return r
	}
	at := len(r.Reasons)
	if r.NoContext() {
		at--
	}
	r.Reasons = slices.Insert(slices.Clone(r.Reasons), at, Reason{"alias_exploit", "Exploitation héritée de l'alias " + cve + " (autre implémentation) : elle ne compte pas ici.", Assumed})
	return r
}

// assessment rassemble les raisons d'un constat : faits observés (detected), hypothèses
// (assumed), et raisons de le garder (positive).
type assessment struct {
	detectedUnused, detectedUnlikely, assumedUnused, assumedUnlikely, positive []Reason
	linked                                                                     bool // code Go vulnérable lié dans le binaire
}

// tooling : le paquet est embarqué dans un outil de build (répertoire d'outillage, ou binaire
// Go d'un outil de build vérifié livré par npm).
func (as *assessment) tooling(in Input) {
	if where, ok := toolingLocation(in.Locations); ok {
		as.detectedUnlikely = append(as.detectedUnlikely, Reason{"tooling_location", "Embarqué dans " + where + " : outil de build, pas l'application.", Detected})
	} else if tool, ok := NodeModulesTool(in.Locations); ok && in.Ecosystem == "Go" && NpmBuildTool(tool) {
		as.detectedUnlikely = append(as.detectedUnlikely, Reason{"tooling_location", "Binaire Go du paquet npm " + tool + " : outil de build, pas l'application.", Detected})
	}
}

// observe relève les faits observés.
func (as *assessment) observe(in Input) {
	as.versionUnknown(in)
	as.goReach(in)
	if up := as.devServerUp(in); in.Facts.DevOnly && !up {
		as.detectedUnlikely = append(as.detectedUnlikely, Reason{"dev_only", devOnlyText(in.Facts.Path), Detected})
	}
	as.tooling(in)
	as.devServer(in)
	as.otherLibc(in)
	if in.Container && (in.Vuln.AV == "L" || in.Vuln.AV == "P") && !in.KEV {
		as.detectedUnlikely = append(as.detectedUnlikely, Reason{"local_only", "Exploitation locale (AV:" + in.Vuln.AV + ") : exige un accès au conteneur.", Detected})
	}
	if !in.KEV && slices.Contains(in.Vuln.Minor, in.Ecosystem) {
		distro, _, _ := strings.Cut(in.Ecosystem, ":")
		as.detectedUnlikely = append(as.detectedUnlikely, Reason{"distro_unimportant", distro + " juge cette faille sans importance : pas de correctif prévu.", Detected})
	}
	if in.NotBooted {
		as.detectedUnused = append(as.detectedUnused, Reason{"kernel_not_booted", "Ancien noyau installé mais pas démarré.", Detected})
	}
	if in.LiveNotice {
		as.detectedUnlikely = append(as.detectedUnlikely, Reason{"livepatch_notice", "Notice du correctif à chaud (Livepatch) : elle annonce un correctif du noyau, pas une faille de plus.", Detected})
	}
	as.service(in)
	if in.Stopped {
		as.detectedUnused = append(as.detectedUnused, Reason{"stopped", "Conteneur arrêté : rien ne s'exécute.", Detected})
	}
	other := in.OtherPlatform
	if other == nil {
		o := OtherPlatform(in.Summary, in.Details)
		other = &o
	}
	if *other {
		as.detectedUnused = append(as.detectedUnused, Reason{"other_platform", "Ne concerne que Windows ou macOS.", Detected})
	}
}

// shortVersion borne une version citée dans une raison, qui tient sur une ligne.
func shortVersion(v string) string {
	if r := []rune(v); len(r) > 20 {
		return string(r[:19]) + "…"
	}
	return v
}

// États d'un service de l'hôte qui l'éloignent du réseau (Input.Service).
const (
	ServiceStopped  = "stopped"
	ServiceLoopback = "loopback"
)

// service : le serveur qui porte la faille est arrêté, ou n'écoute qu'en local. Jamais pour une
// faille exploitée en vrai (KEV) ; et l'écoute locale ne change rien à une faille qui s'exploite
// déjà depuis la machine (vecteur local ou physique).
func (as *assessment) service(in Input) {
	if in.KEV {
		return
	}
	switch {
	case in.Service == ServiceStopped:
		as.detectedUnlikely = append(as.detectedUnlikely, Reason{"service_stopped", "Service installé mais arrêté : la faille compte à nouveau s'il redémarre.", Detected})
	case in.Service == ServiceLoopback && in.Vuln.AV != "L" && in.Vuln.AV != "P":
		as.detectedUnlikely = append(as.detectedUnlikely, Reason{"service_loopback", "Le service n'écoute qu'en local (127.0.0.1, ::1) : injoignable depuis le réseau.", Detected})
	}
}

// disputedOrMissing relève le fait qui écarte une faille non exploitée : contestée.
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
		as.detectedUnlikely = append(as.detectedUnlikely, Reason{"disputed", "Faille contestée par l'éditeur ou les mainteneurs.", Detected})
	}
}

// distroDecision : la distribution a décidé de ne pas corriger cette faille, ou plus tard.
// Un fait (sa décision), jamais pour une faille exploitée, le noyau qui tourne, un service
// qui écoute (ou, tant que les services ne sont pas relevés, un paquet qui en fournit
// d'ordinaire un), ni quand un correctif est déjà publié.
func (as *assessment) distroDecision(in Input) {
	dec, ok := distroDecisions[in.Distro.Status]
	if !ok || !distroApplies(in) {
		return
	}
	distro, _, _ := strings.Cut(in.Ecosystem, ":")
	text := distro + " " + dec.verb
	if why := distroNote(in.Distro.Note); why != "" && dec.code != "distro_eol" {
		text += " : " + why
	}
	as.detectedUnlikely = append(as.detectedUnlikely, Reason{dec.code, text + ".", Detected})
}

// distroDecisions : code et texte de chaque décision.
var distroDecisions = map[string]struct{ code, verb string }{
	"ignored":     {"distro_ignored", "ne corrigera pas"},
	"end-of-life": {"distro_eol", "ne suit plus ce paquet en sécurité"},
	"postponed":   {"distro_postponed", "reporte le correctif"},
	"no-dsa":      {"distro_nodsa", "ne publiera pas d'avis"},
}

// distroApplies : la décision de la distribution peut ranger ce constat. Comme les
// hypothèses, elle s'efface devant une exploitation probable (EPSS ≥ 10 %, seuil de
// third_party) et sur une cible exposée : Debian juge l'impact en général, pas ici. Dans un
// conteneur, elle ne vaut que pour une image utilisée telle quelle : la décision de sa
// distribution de base est celle de son éditeur. Une image que vous développez reste à vous,
// base comprise (vous pouvez en changer).
func distroApplies(in Input) bool {
	switch {
	case in.KEV, in.Fixed != "", in.Listening, in.Exposed, in.EPSSKnown && in.EPSS >= 0.1:
		return false
	case in.Container && !in.ThirdParty:
		return false
	case isKernel(in.Package) && !in.NotBooted && !in.Container:
		return false
	}
	return in.ServicesKnown || !possibleDaemon(in)
}

// distroNote traduit les raisons les plus courantes du suivi de Debian.
func distroNote(note string) string {
	n := strings.ToLower(note)
	switch {
	case n == "":
		return ""
	case strings.Contains(n, "minor issue"):
		return "impact mineur"
	case strings.Contains(n, "not covered by security support"):
		return "hors du suivi de sécurité"
	case strings.Contains(n, "non-free not supported"), strings.Contains(n, "contrib not supported"):
		return "paquet hors de main, non suivi"
	case strings.Contains(n, "will be removed"):
		return "paquet bientôt retiré"
	case strings.Contains(n, "point release"):
		return "correctif à la prochaine version intermédiaire"
	case strings.Contains(n, "fixed upstream"):
		return "en attente du correctif amont"
	case strings.Contains(n, "intrusive"):
		return "correctif trop lourd pour cette version"
	}
	return "« " + clip(note, 50) + " »"
}

// surface : la partie du paquet source qui porte la faille est-elle installée ? On ne le
// dit que pour les paquets sources listés dans surfaceRules et quand on connaît tous les
// paquets binaires installés. Un fait, qui vaut même pour une faille exploitée en vrai
// (KEV) : le programme visé n'est pas là. Elle est alors rangée « probablement hors
// d'atteinte » plutôt que « non utilisée » : installer le serveur la rendrait atteignable.
func (as *assessment) surface(in Input) {
	if in.Facts.Binaries == nil || !hasSurfaceRule(in.Ecosystem, in.Package) {
		return
	}
	part, ok := surfaceMissing(in.Package, in.Facts.Binaries, in.Summary+" "+in.Details)
	if !ok {
		return
	}
	r := Reason{"surface_not_installed", "Composant absent : " + part + " n'est pas installé ici.", Detected}
	if in.KEV {
		as.detectedUnlikely = append(as.detectedUnlikely, r)
		return
	}
	as.detectedUnused = append(as.detectedUnused, r)
}

// devOnlyText : la raison d'une dépendance de développement, et par où elle arrive.
func devOnlyText(path string) string {
	if path == "" {
		return "Dépendance de développement : non chargée en production."
	}
	return "Dépendance de développement, via " + clipPath(path, 55) + "."
}

// clipPath abrège un chemin de dépendances trop long par le milieu, en gardant son début et
// sa fin : « a > b > c > d > e » → « a > … > d > e ».
func clipPath(p string, n int) string {
	if len([]rune(p)) <= n {
		return p
	}
	parts := strings.Split(p, " > ")
	for len(parts) > 3 {
		parts = append(parts[:1], parts[2:]...)
		short := parts[0] + " > … > " + strings.Join(parts[1:], " > ")
		if len([]rune(short)) <= n {
			return short
		}
	}
	return clip(p, n-1)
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
			"Code vulnérable (%s) absent du binaire compilé.", list(paths, 1)), Detected})
		return
	}
	as.linked = true
	as.positive = append(as.positive, Reason{"go_linked", fmt.Sprintf("Code vulnérable (%s) présent dans le binaire.", list(hit, 2)), Detected})
}

// assume pose les hypothèses sur un paquet système dans un conteneur.
func (as *assessment) assume(in Input, now time.Time) {
	switch {
	case isKernel(in.Package):
		// Un fait, pas une hypothèse : même exploitée ailleurs, une faille du noyau ne
		// s'exécute pas depuis les fichiers d'un conteneur (il tourne sur le noyau de l'hôte).
		as.detectedUnused = append(as.detectedUnused, Reason{"kernel_in_container", "Noyau dans un conteneur : c'est celui de l'hôte qui tourne.", Detected})
		return
	case explicitInstall(in.Facts.LayerCmd, in.Package):
		as.positive = append(as.positive, Reason{"explicit_install", "Installé explicitement par le Dockerfile.", Detected})
		return
	}
	if tool, ok := systemTool(in.Package); ok {
		as.assumedUnlikely = append(as.assumedUnlikely, Reason{"system_tool", fmt.Sprintf(
			"Outil de la couche de base (%s) : l'application ne l'appelle pas.", tool), Assumed})
	}
	as.minorFeature(in)
	if in.EPSSKnown && in.EPSS < 0.01 && !in.KEV && !newCVE(in.Published, now) {
		as.assumedUnlikely = append(as.assumedUnlikely, Reason{"low_epss", fmt.Sprintf(
			"Exploitation très peu probable (EPSS %s) sur un paquet système.", pct(in.EPSS)), Assumed})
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
			"Ne touche que %s, rarement utilisé.", feat), Assumed})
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
	if (isKernel(in.Package) && !in.NotBooted) || (!in.ServicesKnown && possibleDaemon(in)) {
		return
	}
	if in.Fixed == "" && in.EPSSKnown && in.EPSS < 0.01 && !in.KEV && !in.Published.IsZero() && !newCVE(in.Published, now) {
		as.assumedUnlikely = append(as.assumedUnlikely, Reason{"no_fix_low_epss", fmt.Sprintf(
			"Sans correctif et peu exploitée (EPSS %s) : rien à faire avant le correctif.", pct(in.EPSS)), Assumed})
	}
}

// verdict retient le niveau le plus fort parmi les raisons qui restent ; toutes les raisons
// de bruit sont affichées, les faits observés d'abord.
func (as *assessment) verdict(in Input, os bool) Result {
	// Un paquet vu dans le binaire ou une faille exploitée en vrai ne tombe jamais
	// sur une simple hypothèse.
	if in.KEV {
		as.positive = append(as.positive, Reason{"kev", "Exploitée en vrai (catalogue KEV).", Detected})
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
			"Logiciel tiers : se corrige par une nouvelle version de l'éditeur.", Assumed,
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

// ExposedUnsureText : la raison exposed quand l'exposition reste à vérifier.
const ExposedUnsureText = "Peut être joignable de l'extérieur : port publié, aucune adresse publique lue, à vérifier."

// keepReasons dit pourquoi un constat pertinent mérite qu'on s'y arrête.
func (as *assessment) keepReasons(in Input, os bool) []Reason {
	positive := as.positive
	switch {
	case in.Exposed && in.ExposureUnsure:
		positive = append(positive, Reason{"exposed", ExposedUnsureText, Assumed})
	case in.Exposed:
		positive = append(positive, Reason{"exposed", "La cible est joignable de l'extérieur.", Detected})
	}
	if in.ByCPE {
		positive = append(positive, Reason{"server_version", "Version du serveur (" + shortVersion(in.Version) + ") dans les versions touchées selon le NIST.", Detected})
	}
	if in.EPSSKnown && in.EPSS >= 0.1 {
		positive = append(positive, Reason{"epss_high", fmt.Sprintf("Exploitation probable (EPSS %s).", pct(in.EPSS)), Detected})
	}
	if !os && !in.Facts.DevOnly && len(positive) == 0 {
		positive = append(positive, Reason{"app_dependency", "Dépendance de l'application.", Assumed})
	}
	if in.Fixed == "" && len(positive) > 0 && onlyThreat(positive) && !reachableHere(in) {
		positive = append(positive, Reason{"no_context", "Sans correctif ni fait qui la rende atteignable ici : haute, pas urgente.", Assumed})
	}
	return positive
}

// onlyThreat : les raisons de garder le constat ne disent que la menace en général (exploitée
// ailleurs, exploitation probable, serveur de dev seulement possible), aucun fait de la cible (exposée, code chargé, installé par
// le Dockerfile, service qui écoute…).
func onlyThreat(rs []Reason) bool {
	for _, r := range rs {
		if r.Code != "kev" && r.Code != "epss_high" && r.Code != "dev_server_possible" {
			return false
		}
	}
	return true
}

// reachableHere : sur l'hôte, ce que la cible dit déjà atteignable sans raison à montrer : un
// service qui écoute, le noyau qui tourne, ou un paquet à démon tant que les services qui
// écoutent ne sont pas relevés.
func reachableHere(in Input) bool {
	if in.Container {
		return false
	}
	return in.Listening || (isKernel(in.Package) && !in.NotBooted) || (!in.ServicesKnown && possibleDaemon(in))
}

// NoContext : le constat est pertinent par sa seule menace, sans correctif ni fait de la
// cible (raison no_context). Sa priorité ne dépasse pas « haute » : sans correctif, il
// resterait sinon urgent sans fin, sans rien qu'on puisse faire de plus.
func (r Result) NoContext() bool {
	return r.Level == Relevant && len(r.Reasons) > 0 && r.Reasons[len(r.Reasons)-1].Code == "no_context"
}

// pct écrit une probabilité en pourcentage, à la française (« 0,20 % », « 35 % »).
func pct(p float64) string {
	if p >= 0.1 {
		return fmt.Sprintf("%.0f %%", p*100)
	}
	return strings.Replace(fmt.Sprintf("%.2f %%", p*100), ".", ",", 1)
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
	rest := len(s) - n
	if rest == 1 {
		return strings.Join(s[:n], ", ") + " et 1 autre"
	}
	return strings.Join(s[:n], ", ") + fmt.Sprintf(" et %d autres", rest)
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

func mentionsOtherOS(s string) bool {
	return exotic(s) || containsFold(s, "windows") || containsFold(s, "macos") || containsFold(s, "os x")
}

// exotic : ſ ou le signe kelvin, que l'insensibilité à la casse confond avec s et k. Les
// préfiltres ASCII ne s'appliquent pas à un tel texte : l'expression régulière décide.
func exotic(s string) bool { return strings.Contains(s, "\u017f") || strings.Contains(s, "\u212a") }

// containsFold : s contient sub (en minuscules ASCII), à la casse près, sans copier s.
func containsFold(s, sub string) bool {
	if sub == "" {
		return true
	}
	first := sub[0]
	for i := 0; i+len(sub) <= len(s); i++ {
		if lowerASCII(s[i]) != first {
			continue
		}
		j := 1
		for j < len(sub) && lowerASCII(s[i+j]) == sub[j] {
			j++
		}
		if j == len(sub) {
			return true
		}
	}
	return false
}

func lowerASCII(b byte) byte {
	if 'A' <= b && b <= 'Z' {
		return b + 'a' - 'A'
	}
	return b
}

// TextRules identifie les règles d'OtherPlatform et de Disputed : leur résultat, rangé avec
// la fiche, est à recalculer quand elles changent.
func TextRules() string {
	return strings.Join([]string{platformRe.String(), unixRe.String(), disputedRe.String(), confirmedRe.String()}, "\n")
}

// disputedRe : les marqueurs normalisés des fiches CVE, « ** DISPUTED ** » en tête et la
// note finale (« NOTE: the vendor disputes this… », « Note: This has been disputed by… »).
// Une mention ordinaire (« initially disputed but later confirmed ») ne compte pas.
var disputedRe = regexp.MustCompile(`\*\*\s*DISPUTED\s*\*\*|(?i:\bnote:[^.]{0,80}\bdisput(e|es|ed)\b)`)

// confirmedRe : la contestation a été levée depuis.
var confirmedRe = regexp.MustCompile(`(?i)\b(later|subsequently|since been|been) confirmed\b|\bno longer disputed\b`)

// Disputed indique une faille contestée par l'éditeur ou les mainteneurs, d'après les
// marqueurs des fiches CVE. Comme OtherPlatform, l'appelant le calcule une fois par faille.
func Disputed(summary, details string) bool {
	// Les deux formes contiennent « disput » : sans ce mot, inutile de parcourir le texte
	// avec l'expression régulière (insensible à la casse, donc lente).
	if !containsFold(summary, "disput") && !containsFold(details, "disput") && !exotic(summary) && !exotic(details) {
		return false
	}
	text := summary + " " + details
	return disputedRe.MatchString(text) && !confirmedRe.MatchString(text)
}

// OtherPlatform indique qu'une faille ne concerne que Windows ou macOS. Le résultat ne
// dépend que de la faille : l'appelant le calcule une fois par faille (Input.OtherPlatform),
// pas une fois par constat, car l'expression régulière parcourt tout le texte.
func OtherPlatform(summary, details string) bool {
	// Toutes les formes nomment Windows ou macOS (« os x ») : préfiltre, comme Disputed.
	if !mentionsOtherOS(summary) && !mentionsOtherOS(details) {
		return false
	}
	text := summary + " " + details
	if !platformRe.MatchString(text) {
		return false
	}
	// Une faille qui cite aussi Linux ne tombe pas dans ce cas.
	return !unixRe.MatchString(text)
}
