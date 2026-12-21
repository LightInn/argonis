package store

import (
	"maps"
	"slices"
	"time"
)

// Le geste d'une distribution (k3s, RKE2) dont aucun nœud n'envoie son inventaire : le chart lit
// le cluster depuis un pod, ou un nœud seulement porte ses composants. Ses failles sont celles
// des composants que la distribution livre (coredns, traefik…) ; la monter ne les corrige que si
// une version plus récente existe. Le geste se propose donc seulement quand la version de ses
// nœuds (liste des nœuds, kubelet) et la dernière de leur branche (canaux lus chaque jour par le
// collecteur) sont connues et diffèrent : « v1.35.0+k3s1 → v1.35.12+k3s1 », jusqu'à N failles.
// À jour, il disparaît et ses failles attendent un correctif. Si l'une des deux versions manque,
// Argonis ne peut pas évaluer le geste : il reste, sans chiffre de failles corrigées, rangé en
// entretien, et dit comment donner la version. Plusieurs clusters dans le même cas (même
// distribution, même version, même cible) ne font qu'un geste.

// channelsFresh : au-delà, des canaux lus ne disent plus la dernière version (lecture coupée
// par le réglage, ou hors ligne depuis des jours) : le geste redevient non évalué.
const channelsFresh = 72 * time.Hour

// distroState : ce qu'Argonis sait du geste d'une distribution.
const (
	distroAssessed       = iota // version des nœuds et dernière de leur branche connues
	distroUnknownVersion        // aucun nœud ne dit sa version
	distroUnknownLatest         // version connue, dernière version publiée inconnue
)

// clusterNodes : un cluster du geste et ses nœuds sans Argonis, avec leur version.
type clusterNodes struct {
	cluster string
	nodes   []clusterNode
}

// distroTargets décide, pour chaque geste d'une distribution sans nœud qui envoie son inventaire,
// s'il se propose, vers quelle version, et réunit les clusters dans le même cas.
func distroTargets(acc map[string]*actAcc, c *planCounts, channels map[string]DistroChannels, now time.Time) {
	groups := map[string][]string{}
	for k, x := range acc {
		d := x.dist
		if x.svc != nil || d == nil || d.cluster == "" || !x.hasComponents() {
			continue
		}
		if gk, ok := assessDistro(x, k, c, channels, now); ok {
			groups[gk] = append(groups[gk], k)
		}
	}
	for gk, keys := range groups {
		if len(keys) > 1 {
			mergeDistros(acc, c, gk, keys)
		}
	}
}

// assessDistro : ce qu'Argonis sait du geste x (clé k), et la clé du geste commun aux clusters
// dans le même cas ; ok faux : à jour, le geste disparaît (dropOnLatest).
func assessDistro(x *actAcc, k string, c *planCounts, channels map[string]DistroChannels, now time.Time) (string, bool) {
	d := x.dist
	d.clusters = []clusterNodes{{d.cluster, x.others}}
	d.current = x.oldestNode()
	ch, ok := channels[d.distro]
	ok = ok && now.Sub(ch.Checked) <= channelsFresh
	switch {
	case d.current == "":
		d.state = distroUnknownVersion
		unassessed(x, k, c)
		return ActService + "|" + d.distro + "|version-inconnue", true
	case !ok:
		d.state = distroUnknownLatest
		unassessed(x, k, c)
	default:
		d.target = ch.target(d.current)
		if !distroNewer(d.target, d.current) {
			// À jour : ses failles attendent un correctif.
			x.a.OnLatest, x.a.VersionCheck = true, CheckLatest
			return "", false
		}
		x.a.From, x.a.To, x.a.UpTo, x.a.VersionCheck = d.current, d.target, true, CheckNewer
		x.a.distroTarget = d.target
	}
	return ActService + "|" + d.distro + "|" + d.current + "|" + d.target, true
}

// unassessed : un geste qu'Argonis ne peut pas évaluer ne dit corriger aucune faille ; elles
// attendent (settle), et le geste, sans urgence, rejoint l'entretien.
func unassessed(x *actAcc, k string, c *planCounts) {
	for v := range x.vulns {
		delete(c.by[v], k)
	}
	x.vulns = map[string]bool{}
	x.kev, x.kevs, x.urgent = nil, nil, nil
	a := &x.a
	a.Relevant, a.Exploited, a.Urgent, a.Priority = 0, 0, false, 0
	a.VersionCheck = CheckUnknown
}

// mergeDistros : un geste pour les clusters keys, dans le même cas. Son identifiant dit la
// version et la cible : une décision prise dessus ne vaut plus pour la version suivante.
func mergeDistros(acc map[string]*actAcc, c *planCounts, gk string, keys []string) {
	slices.Sort(keys)
	first := acc[keys[0]]
	fd := first.dist
	g := &actAcc{
		a: first.a, vulns: map[string]bool{}, targets: map[string]bool{}, replicas: map[string]int{}, via: map[string]int{},
		ecos: map[string]bool{}, pkgs: map[string]bool{}, managers: map[string]bool{},
		dist: &distroAcc{
			distro: fd.distro, cluster: fd.cluster, comps: map[string]map[string]bool{}, pods: map[string]bool{},
			current: fd.current, target: fd.target, state: fd.state,
		},
	}
	a := &g.a
	a.Targets, a.Relevant, a.Urgent, a.Priority = nil, 0, false, 0
	for _, k := range keys {
		g.absorbDistro(acc[k])
		c.moveFixes(acc[k], k, gk)
		delete(acc, k)
	}
	for _, rel := range g.vulns {
		if rel {
			a.Relevant++
		}
	}
	a.Exploited = len(g.kev)
	a.ID, a.merged = gk, keys
	acc[gk] = g
}

// absorbDistro ajoute au geste commun g celui d'un cluster : failles, cibles, composants, nœuds.
func (g *actAcc) absorbDistro(x *actAcc) {
	for v, rel := range x.vulns {
		g.vulns[v] = g.vulns[v] || rel
	}
	maps.Copy(g.targets, x.targets)
	for v := range x.kevs {
		g.kevs = addKey(g.kevs, v)
	}
	for v := range x.urgent {
		g.urgent = addKey(g.urgent, v)
	}
	for t := range x.exposed {
		g.exposed = addKey(g.exposed, t)
	}
	for _, v := range x.kev {
		if !slices.Contains(g.kev, v) {
			g.kev = append(g.kev, v)
		}
	}
	for comp, vs := range x.dist.comps {
		if g.dist.comps[comp] == nil {
			g.dist.comps[comp] = map[string]bool{}
		}
		maps.Copy(g.dist.comps[comp], vs)
	}
	maps.Copy(g.dist.pods, x.dist.pods)
	g.dist.clusters = append(g.dist.clusters, x.dist.clusters...)
	g.others = append(g.others, x.others...)
	a := &g.a
	a.Targets = append(a.Targets, x.a.Targets...)
	a.Urgent = a.Urgent || x.a.Urgent
	a.Priority = max(a.Priority, x.a.Priority)
}

// clusterNames : les clusters du geste, triés.
func (d *distroAcc) clusterNames() []string {
	names := make([]string, 0, len(d.clusters))
	for _, c := range d.clusters {
		names = append(names, c.cluster)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// componentNames : les composants du geste, sans compte de failles (geste non évalué).
func (d *distroAcc) componentNames() string {
	return listNames(slices.Sorted(maps.Keys(d.comps)))
}
