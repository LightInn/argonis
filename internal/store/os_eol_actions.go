package store

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/report"
)

// Le geste d'un système en fin de support (ActOSEnd), un par version de distribution.
//
// « Debian 11 n'est plus suivie par la sécurité depuis le 31 août 2026, sur 2 instances et 5
// images : migrer vers Debian 13 (37 failles en attente ne seront jamais corrigées). » Il porte
// les machines et instances (migrer le système, une version à la fois) et les images (les
// reconstruire sur une base suivie). Les reconstructions de ces images, regroupées ou non (voir
// rebuild_groups.go), s'y fondent : reconstruire sur une base à jour de Debian 11 ne sert plus à
// grand-chose, c'est la même reconstruction, sur Debian 13.
//
// Ses failles sans correctif restent comptées en attente (ActionPlan.Waiting), et celles qui
// attendent sur un système en fin de support le sont aussi dans WaitingNever. Une seule règle
// pour « jamais corrigée », celle du geste : sur une cible dont le système n'a plus de
// correctif, aucun ne viendra, même si la faille attend aussi ailleurs (une machine Ubuntu Pro,
// un autre système). Le résumé compte donc, par faille, ce que les gestes comptent par cible. Le geste n'est pas urgent par lui-même (rien n'est exploité de plus), il
// le devient s'il reprend une reconstruction urgente.
//
// Ubuntu après sa maintenance standard (OSPro) a le même geste, sans rien compter « jamais » :
// les correctifs ne s'installent plus qu'avec Ubuntu Pro (ESM). Une machine qui a déjà des
// paquets « +esm » l'a : pas de geste pour elle. Pendant la LTS de Debian, rien : les correctifs
// arrivent par la même archive.

// ActOSEnd : système d'une machine ou d'une image en fin de support : le migrer (os_eol_actions.go).
const ActOSEnd = "os_eol"

// ActionOSEnd : le système en fin de support d'un geste ActOSEnd, et ce qu'il touche.
type ActionOSEnd struct {
	*OSEnd

	Machines  []string // machines (hôtes, VM), triées
	Instances []string // instances Incus ou conteneurs Proxmox, triés
	Images    []string // images (conteneurs, pods), triées
	// Waiting : failles distinctes de ce système sur ces cibles sans correctif publié (en attente) ;
	// WaitingRelevant : dont celles qui vous concernent.
	Waiting, WaitingRelevant int

	own    bool             // une des images est construite par vous (à reconstruire puis redéployer)
	guests []*report.Deploy // instances Incus et conteneurs Proxmox, dans l'ordre d'Instances
	hosts  int              // hôtes distincts de ces instances
}

// osEndKey : un geste par version de distribution (« os_eol|debian:11 »).
func osEndKey(o *OSEnd) string {
	return ActOSEnd + "|" + strings.ToLower(o.Distro) + ":" + o.Version
}

// osEndGroup : un geste ActOSEnd en construction.
type osEndGroup struct {
	x                        *actAcc
	machines, inst, images   map[string]bool
	guests                   map[string]*report.Deploy // instance → où la piloter
	hosts                    map[string]bool           // leurs hôtes (machines Argonis)
	waiting, waitingRelevant map[string]bool
	used, own                bool // images utilisées telles quelles, construites par vous
}

// regroupBases : les reconstructions sur une même image de base ne font qu'un geste
// (groupRebuilds), puis celles d'un système en fin de support rejoignent le geste de ce système
// (osEndActions), dont il renvoie les failles qui attendent pour rien.
func regroupBases(acc map[string]*actAcc, c *planCounts, sn *snapshot, links map[string]targetLinks, now time.Time) map[string]bool {
	groupRebuilds(acc, c)
	return osEndActions(acc, c, sn, links, now)
}

// osEndActions ajoute les gestes de fin de support, y fond les reconstructions des images de ces
// systèmes, et renvoie les failles qui attendent sur un système en fin de support (vrai : l'un
// d'eux a encore un support payant).
// Appelé après groupRebuilds et avant settle.
func osEndActions(acc map[string]*actAcc, c *planCounts, sn *snapshot, links map[string]targetLinks, now time.Time) map[string]bool {
	var mine []*Finding
	never := map[string]bool{}
	for i := range sn.findings {
		f := &sn.findings[i]
		if dismissedAt(f, now) || f.Relevance == relevance.Unused {
			continue
		}
		ended := f.OSEnd != nil && isOSPackage(f)
		if ended && !bundledEnded(acc, sn, f) {
			mine = append(mine, f)
		}
		c.noteNever(f, ended, never)
	}
	groups := map[string]*osEndGroup{}
	absorbRebuilds(acc, c, groups, mine)
	for _, f := range mine {
		groupFor(groups, acc, f.OSEnd, f.Ecosystem).add(f, links)
	}
	addOSTargets(acc, groups, sn.osTargets, links)
	for _, g := range groups {
		g.finish()
	}
	return never
}

// osTarget : une cible dont l'inventaire contient un système en fin de support (snapshot.osTargets).
type osTarget struct {
	sourceEnd

	ft *FindingTarget
}

// addOSTargets range sous le geste de leur système les cibles qui le contiennent, failles connues
// ou non : c'est quand plus rien n'est publié pour un système que le geste doit parler. Les
// machines et instances, et les images que vous construisez ; une image utilisée telle quelle
// n'y est que par ses failles (sa mise à jour est le geste de l'éditeur).
func addOSTargets(acc map[string]*actAcc, groups map[string]*osEndGroup, ts []osTarget, links map[string]targetLinks) {
	for _, t := range ts {
		if t.ft.Kind != KindHost && t.ft.Origin == OriginUsed {
			continue
		}
		g := groupFor(groups, acc, t.end, t.eco)
		if g.x.targets[t.ft.TargetID] {
			continue
		}
		f := &Finding{FindingTarget: t.ft} // la cible seule : sa partie partagée n'est pas modifiée
		g.addProject(f)
		g.x.addTarget(f, links)
		g.place(f)
	}
}

// bundledEnded : le constat est celui d'un composant de k3s ou RKE2 (klipper-lb sur une Alpine
// finie) : le reconstruire ne tiendrait pas, la distribution le redéploie. Il rejoint le geste de
// la distribution, s'il y en a un, au lieu d'un geste de migration impossible.
func bundledEnded(acc map[string]*actAcc, sn *snapshot, f *Finding) bool {
	k, ok := bundledKey(sn, f)
	if !ok {
		return false
	}
	if x := acc[k]; x != nil {
		distro, comp, _ := componentOf(f)
		x.addBundled(f, distro, comp)
	}
	return true
}

// absorbRebuilds fond dans le geste de leur système les reconstructions d'images en fin de
// support : elles apportent leurs cibles, projets et failles corrigées.
func absorbRebuilds(acc map[string]*actAcc, c *planCounts, groups map[string]*osEndGroup, mine []*Finding) {
	byEco := map[string]*OSEnd{}
	for _, f := range mine {
		byEco[f.Ecosystem] = f.OSEnd
	}
	for _, k := range slices.Sorted(maps.Keys(acc)) {
		x := acc[k]
		if x.a.Kind != ActRebuild {
			continue
		}
		// Son écosystème est celui de son premier constat : ses paquets système disent le sien.
		i := slices.IndexFunc(slices.Sorted(maps.Keys(x.ecos)), func(e string) bool { return byEco[e] != nil })
		if i < 0 {
			continue
		}
		eco := slices.Sorted(maps.Keys(x.ecos))[i]
		g := groupFor(groups, acc, byEco[eco], eco)
		g.x.absorb(x)
		// absorb nomme le projet d'une reconstruction seule ; un regroupement porte déjà les siens.
		g.x.a.Projects = append(g.x.a.Projects, x.a.Projects...)
		// Le geste d'un constat (GestureKeys) peut être l'une d'elles : elle reste retrouvable.
		g.x.a.merged = append(append(g.x.a.merged, k), x.a.merged...)
		if g.x.a.Deploy == nil {
			g.x.a.Deploy = x.a.Deploy
		}
		g.own = true
		c.moveFixes(x, k, g.x.a.ID)
		delete(acc, k)
	}
}

// noteNever range un constat : sans correctif sur un système qui n'en aura plus (never, vrai
// si un support payant le couvre encore), ou sur un système encore suivi (followed).
func (c *planCounts) noteNever(f *Finding, ended bool, never map[string]bool) {
	switch {
	case !ended || !f.OSEnd.Never():
		c.followed[f.VulnID] = true
	case f.Fixed == "":
		never[f.VulnID] = never[f.VulnID] || f.OSEnd.Paid
	}
}

// countFollowed : parmi les failles en attente, celles qu'un correctif peut encore venir
// corriger quelque part : hors de never, ou présentes aussi sur un système suivi. Une faille
// peut être des deux comptes (WaitingNever et WaitingFollowed).
func (c *planCounts) countFollowed(never map[string]bool) int {
	n := 0
	for v := range c.waiting {
		if _, ended := never[v]; !ended || c.followed[v] {
			n++
		}
	}
	return n
}

// countWaiting : parmi les failles en attente, celles de never.
func (c *planCounts) countWaiting(never map[string]bool) int {
	n := 0
	for v := range never {
		if c.waiting[v] {
			n++
		}
	}
	return n
}

// paidAmong : l'une des failles comptées attend sur un système qu'un support payant couvre
// encore (ELTS de Debian) : « jamais » s'entend hors de lui.
func (c *planCounts) paidAmong(never map[string]bool) bool {
	for v, paid := range never {
		if paid && c.waiting[v] {
			return true
		}
	}
	return false
}

// groupFor : le geste du système o, créé au premier besoin.
func groupFor(groups map[string]*osEndGroup, acc map[string]*actAcc, o *OSEnd, eco string) *osEndGroup {
	key := osEndKey(o)
	if g := groups[key]; g != nil {
		return g
	}
	x := &actAcc{
		a:     Action{ID: key, Kind: ActOSEnd, Ecosystem: eco, OS: &ActionOSEnd{OSEnd: o}},
		vulns: map[string]bool{}, targets: map[string]bool{}, replicas: map[string]int{}, via: map[string]int{},
		ecos: map[string]bool{}, pkgs: map[string]bool{}, managers: map[string]bool{},
	}
	if old := acc[key]; old != nil {
		x = old // ne devrait pas arriver : une seule source de cette clé
	}
	acc[key] = x
	g := &osEndGroup{x: x, machines: map[string]bool{}, inst: map[string]bool{}, guests: map[string]*report.Deploy{}, hosts: map[string]bool{}, images: map[string]bool{}, waiting: map[string]bool{}, waitingRelevant: map[string]bool{}}
	groups[key] = g
	return g
}

// add range un constat d'un système en fin de support sous son geste.
func (g *osEndGroup) add(f *Finding, links map[string]targetLinks) {
	x := g.x
	a := &x.a
	g.addProject(f)
	x.addTarget(f, links)
	g.place(f)
	if f.Fixed == "" {
		g.waiting[f.VulnID] = true
		if f.Relevance == relevance.Relevant {
			g.waitingRelevant[f.VulnID] = true
			a.Priority = max(a.Priority, f.Priority)
		}
	}
}

// addProject : le projet de la cible du constat, le premier, puis les autres.
func (g *osEndGroup) addProject(f *Finding) {
	a := &g.x.a
	if p := projectOf(f); a.Project == "" {
		a.Project = p
	} else if p != a.Project && !slices.Contains(a.memberProjects, p) {
		a.memberProjects = append(a.memberProjects, p)
	}
}

// place range la cible du constat : machine, instance (Incus, Proxmox) ou image.
func (g *osEndGroup) place(f *Finding) {
	switch {
	case f.Kind == KindHost && f.Deploy != nil && f.Deploy.Instance != "":
		g.inst[displayTarget(f)] = true
		if guestOf(f.Deploy) {
			g.guests[displayTarget(f)] = f.Deploy
			g.hosts[f.Node] = true
		}
	case f.Kind == KindHost:
		g.machines[displayTarget(f)] = true
	default:
		img := NormImage(f.Image)
		if img == "" {
			img = displayTarget(f)
		}
		g.images[img] = true
		g.used = g.used || f.Origin == OriginUsed
		g.own = g.own || f.Origin != OriginUsed
		if g.x.a.Deploy == nil {
			g.x.a.Deploy = f.Deploy
		}
	}
}

// finish : les listes de l'ActionOSEnd, et les failles pertinentes que les reconstructions fondues corrigent.
func (g *osEndGroup) finish() {
	a := &g.x.a
	if a.Project == "" && len(a.memberProjects) > 0 {
		a.Project = a.memberProjects[0]
	}
	a.Relevant = 0
	for _, rel := range g.x.vulns {
		if rel {
			a.Relevant++
		}
	}
	oe := a.OS
	oe.Machines, oe.Instances, oe.Images = sortedKeys(g.machines), sortedKeys(g.inst), sortedKeys(g.images)
	oe.Waiting, oe.WaitingRelevant, oe.own = len(g.waiting), len(g.waitingRelevant), g.own
	oe.guests, oe.hosts = oe.guests[:0], len(g.hosts)
	for _, name := range oe.Instances {
		if d := g.guests[name]; d != nil {
			oe.guests = append(oe.guests, d)
		}
	}
	slices.SortFunc(a.Projects, func(p, q string) int { return cmp.Compare(strings.ToLower(p), strings.ToLower(q)) })
	a.Projects = slices.DeleteFunc(slices.Compact(a.Projects), func(p string) bool { return p == "" })
	// L'étape de redéploiement ne nomme un outil que pour une seule image construite par vous.
	if len(oe.Images) != 1 || !g.own {
		a.Deploy = nil
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// osEndSteps : le titre, puis les étapes : ce qui est vrai du système, les machines à migrer
// (instances comprises, avec leur instantané), les images à reconstruire. La commande, quand
// le geste touche des instances : leurs instantanés, pris depuis l'hôte.
func osEndSteps(a *Action, x *actAcc) ([]string, string) {
	oe := a.OS
	if oe == nil || oe.OSEnd == nil {
		return nil, ""
	}
	a.Title = osEndTitle(oe)
	steps := []string{osEndState(oe)}
	if s := osEndPaid(oe); s != "" {
		steps = append(steps, s)
	}
	cmd := ""
	if n := len(oe.Machines) + len(oe.Instances); n > 0 {
		steps = append(steps, osMachinesStep(oe))
		var guests []string
		guests, cmd = osGuestSteps(oe)
		steps = append(steps, guests...)
	}
	if len(oe.Images) > 0 {
		steps = append(steps, osImagesStep(oe))
		steps = append(steps, sameBaseStep(a)...)
		steps = append(steps, buildSteps(a)...)
		if oe.own {
			steps = append(steps, redeploySteps(a, x)...)
		}
	}
	if oe.Offline {
		steps = append(steps, "Date tirée du repli embarqué dans Argonis : endoflife.date n'a pas encore pu être lu.")
	}
	return steps, cmd
}

// osEndTitle : « Migrer Debian 11 vers Debian 13 sur 2 instances et 5 images (plus suivie par
// la sécurité depuis août 2026) ».
func osEndTitle(oe *ActionOSEnd) string {
	to := cmp.Or(oe.NextName(), "une version suivie")
	where := osWhere(oe)
	if oe.Phase == OSPro {
		return "Migrer " + oe.Name() + " vers " + to + where + ", ou activer Ubuntu Pro (maintenance standard finie depuis " + monthYear(oe.EOL) + ")"
	}
	return "Migrer " + oe.Name() + " vers " + to + where + " (plus suivie par la sécurité depuis " + monthYear(oe.EOL) + ")"
}

// osWhere : « sur web1 », « sur 2 instances et 5 images ».
func osWhere(oe *ActionOSEnd) string {
	var parts []string
	one := ""
	for _, p := range []struct {
		names []string
		many  string
	}{{oe.Machines, "machines"}, {oe.Instances, "instances"}, {oe.Images, "images"}} {
		switch n := len(p.names); n {
		case 0:
		case 1:
			parts, one = append(parts, "1 "+strings.TrimSuffix(p.many, "s")), p.names[0]
		default:
			parts = append(parts, strconv.Itoa(n)+" "+p.many)
		}
	}
	switch len(parts) {
	case 0:
		return ""
	case 1:
		if one != "" {
			return " sur " + one
		}
		return " sur " + parts[0]
	}
	return " sur " + strings.Join(parts[:len(parts)-1], ", ") + " et " + parts[len(parts)-1]
}

// osEndState : ce qui est vrai du système, et ce que ça veut dire pour ses failles en attente.
func osEndState(oe *ActionOSEnd) string {
	var s string
	if oe.Phase == OSPro {
		s = oe.Name() + " n'a plus de maintenance standard depuis le " + dayMonthYear(oe.EOL) + " : ses correctifs de sécurité ne s'installent plus qu'avec Ubuntu Pro (ESM), jusqu'au " + dayMonthYear(oe.Extended) + "."
		if oe.Waiting > 0 {
			s += " " + waitingOn(oe) + pluralFr(oe.Waiting, " ne sera corrigée", " ne seront corrigées") + " qu'avec lui" + relevantPart(oe) + "."
		}
		return s
	}
	s = osEndedSentence(oe.OSEnd) + "."
	if oe.Waiting == 0 {
		return s + " " + unpublished(oe)
	}
	by := ""
	if oe.Paid {
		by = " par " + oe.Distro
	}
	return s + " " + waitingOn(oe) + pluralFr(oe.Waiting, " ne sera jamais corrigée", " ne seront jamais corrigées") + by + relevantPart(oe) + "."
}

// unpublished : un système fini sans faille en attente n'en est pas exempt : ses nouvelles
// failles ne sont plus publiées (par Debian, quand un support payant en publie encore ailleurs).
func unpublished(oe *ActionOSEnd) string {
	by := ""
	if oe.Paid {
		by = " par " + oe.Distro
	}
	return "Ses nouvelles failles ne sont même plus publiées" + by + " : n'en voir aucune en attente ne veut pas dire qu'il n'y en a pas."
}

// waitingOn : « 3 failles en attente sur ces cibles », « 1 faille en attente sur cette cible ».
func waitingOn(oe *ActionOSEnd) string {
	on := " en attente sur ces cibles"
	if len(oe.Machines)+len(oe.Instances)+len(oe.Images) == 1 {
		on = " en attente sur cette cible"
	}
	return failles(oe.Waiting) + on
}

// osEndedSentence : « Debian 11 n'est plus suivie par la sécurité depuis le 31 août 2026 ».
func osEndedSentence(o *OSEnd) string {
	s := o.Name() + " n'est plus suivie par la sécurité depuis le " + dayMonthYear(o.EOL)
	if o.Distro == distroDebian {
		s = o.Name() + " n'est plus suivie par la sécurité de Debian, LTS comprise, depuis le " + dayMonthYear(o.EOL)
	}
	return s
}

// migrateTo : « Migrer vers Debian 13. » ("" sans version suivie connue).
func migrateTo(o *OSEnd) string {
	if o.Next == "" {
		return ""
	}
	return " Migrer vers " + o.NextName() + "."
}

func failles(n int) string {
	if n == 1 {
		return "1 faille"
	}
	return strconv.Itoa(n) + " failles"
}

func relevantPart(oe *ActionOSEnd) string {
	if oe.WaitingRelevant == 0 || oe.WaitingRelevant == oe.Waiting {
		return ""
	}
	return " (dont " + strconv.Itoa(oe.WaitingRelevant) + " qui vous " + map[bool]string{true: "concerne", false: "concernent"}[oe.WaitingRelevant == 1] + ")"
}

// osEndPaid : le support payant qui couvre encore le système, sans le présenter comme acquis.
func osEndPaid(oe *ActionOSEnd) string {
	if !oe.Paid {
		return ""
	}
	return "Un support payant (ELTS, par Freexian) publie encore des correctifs jusqu'au " + dayMonthYear(oe.Extended) + ", par une autre archive : si vous l'avez souscrit, Argonis ne le voit pas, et ce geste peut attendre."
}

// osMachinesStep : migrer les machines et instances, selon la distribution.
func osMachinesStep(oe *ActionOSEnd) string {
	names := append(slices.Clone(oe.Machines), oe.Instances...)
	s := "Sur " + strings.Join(names, ", ") + " : "
	to := cmp.Or(oe.Next, "la version suivie")
	switch oe.Distro {
	case distroDebian:
		s += "passer à la version suivante, une à la fois jusqu'à Debian " + to + " (changer le nom de la version dans /etc/apt/sources.list, puis apt update && apt full-upgrade), en suivant les notes de publication de chacune."
	case distroUbuntu:
		s += "sudo do-release-upgrade, d'une LTS à la suivante jusqu'à Ubuntu " + to + "."
		if oe.Phase == OSPro {
			s += " Ou, en attendant, sudo pro attach : Ubuntu Pro est gratuit pour un usage personnel, jusqu'à 5 machines."
		}
	default:
		s += "remplacer la branche dans /etc/apk/repositories (v" + oe.Version + " → v" + to + "), puis apk update && apk upgrade --available, puis redémarrer."
	}
	switch {
	case len(oe.guests) > 0 && len(oe.guests) == len(oe.Instances) && len(oe.Machines) == 0:
		// Les instances ont chacune leur étape, instantané compris.
	case len(oe.Instances) > 0:
		s += " Prendre d'abord un instantané de chaque instance, pour revenir en arrière d'une commande."
	default:
		s += " Sauvegarder d'abord."
	}
	return s
}

// osGuestSteps : pour chaque instance Incus ou conteneur Proxmox, depuis son hôte, l'instantané
// puis la console où migrer, et la façon d'y revenir. La commande prend les instantanés, puis,
// pour une seule instance, ouvre sa console : la migration se suit à l'écran, pas en aveugle.
// Pas de commande commune pour des instances de plusieurs hôtes : aucun ne la lancerait entière.
func osGuestSteps(oe *ActionOSEnd) ([]string, string) {
	if len(oe.guests) == 0 {
		return nil, ""
	}
	name := "avant-" + strings.NewReplacer(".", "-", " ", "-").Replace(strings.ToLower(oe.Distro)+"-"+cmp.Or(oe.Next, "migration"))
	steps := make([]string, 0, len(oe.guests))
	takes := make([]string, 0, len(oe.guests))
	shell := ""
	for _, d := range oe.guests {
		sn := snapshotCommands(d, name)
		shell = guestShell(d, oe.Distro)
		s := d.Instance + ", depuis son hôte : instantané d'abord, " + sn.take
		if sn.noSnap != "" {
			s += " (stockage sans instantané : sauvegarder plutôt avec " + sn.noSnap + ")"
		}
		s += " ; puis migrer dans sa console, " + shell + ". Seulement si la migration a mal tourné, y revenir : " +
			sn.back + ". Une fois l'instance validée, supprimer l'instantané : " + sn.drop + "."
		steps = append(steps, s)
		takes = append(takes, sn.take)
	}
	if oe.hosts > 1 {
		return steps, ""
	}
	// Une prise s'écrit sans groupement (« a || b », voir snapshotCommands) : plusieurs à la suite
	// se séparent par « ; », chacune sur son instance (« a1 || b1 && a2 || b2 » lancerait la
	// seconde création après l'échec de la première). Une seule instance : sa console ensuite,
	// seulement si l'instantané est là.
	cmd := strings.Join(takes, " ; ")
	if len(oe.guests) == 1 {
		cmd += " && " + shell
	}
	return steps, cmd
}

// guestShell : la console root d'une instance, ouverte depuis son hôte (sh sur Alpine, sans bash).
func guestShell(d *report.Deploy, distro string) string {
	if d.Runtime == report.RuntimeIncusHost {
		sh := "bash"
		if distro != distroDebian && distro != distroUbuntu {
			sh = "sh"
		}
		return "incus exec" + incusProjectFlag(d) + " " + shellWord(d.Instance) + " -- " + sh
	}
	return "pct enter " + shellWord(d.Instance)
}

// osImagesStep : reconstruire les images sur une base suivie.
func osImagesStep(oe *ActionOSEnd) string {
	base := strings.ToLower(oe.Distro) + ":" + cmp.Or(oe.Next, "<version suivie>")
	return "Images " + strings.Join(oe.Images, ", ") + " : les reconstruire sur une base suivie (FROM " + base + ", ou la même image d'éditeur dans une version construite sur cette base), puis vérifier l'application : une nouvelle version du système change aussi ses bibliothèques."
}
