package store

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/LightInn/argonis/internal/report"
)

// Les reconstructions sur une même image de base.
//
// Seize projets construits sur la même image de base (même distribution, mêmes paquets aux
// mêmes versions) ont les mêmes failles système, corrigées par le même geste : reconstruire sur
// une base à jour. Ils ne font qu'un geste, « Reconstruire 16 projets sur une base Debian à
// jour », qui les nomme (Action.Projects) et porte toutes leurs cibles. Deux bases différentes
// au même jeu de paquets vulnérables sont regroupées aussi : sans gravité, le geste est le même.

// addBase note un paquet système vulnérable d'une reconstruction (sa signature d'image de base).
func (x *actAcc) addBase(f *Finding) {
	if x.a.Kind != ActRebuild {
		return
	}
	if x.base == nil {
		// Le regroupement reste sur une machine (ou un cluster Kubernetes) : un projet déployé dans
		// deux clusters y garde un geste par cluster.
		where := f.Node
		if c := ClusterOf(f.Deploy); c != "" {
			where = "k8s:" + c
		}
		x.base = map[string]bool{"@" + where: true}
		x.scope = displayScope(f)
	}
	x.base[f.Ecosystem+"|"+f.Package+"|"+f.Version] = true
}

// baseSignature : la machine et les paquets vulnérables de l'image de base, triés.
func (x *actAcc) baseSignature() string {
	keys := slices.Sorted(maps.Keys(x.base))
	return strings.Join(keys, "\n")
}

// groupRebuilds fond les reconstructions de même signature en un geste, et reporte le décompte
// « faille → gestes qui la corrigent ».
func groupRebuilds(acc map[string]*actAcc, c *planCounts) {
	groups := map[string][]string{}
	for k, x := range acc {
		if x.a.Kind == ActRebuild && len(x.base) > 1 {
			sig := x.baseSignature()
			groups[sig] = append(groups[sig], k)
		}
	}
	for sig, keys := range groups {
		if len(keys) < 2 {
			continue
		}
		slices.Sort(keys)
		sum := sha256.Sum256([]byte(sig))
		gk := ActRebuild + "|base:" + hex.EncodeToString(sum[:6])
		g := mergeRebuilds(acc, keys)
		for _, k := range keys {
			c.moveFixes(acc[k], k, gk)
			delete(acc, k)
		}
		g.a.ID, g.a.merged = gk, keys
		acc[gk] = g
	}
}

// moveFixes : les failles que corrigeait le geste k le sont désormais par le geste gk.
func (c *planCounts) moveFixes(x *actAcc, k, gk string) {
	for v := range x.vulns {
		if by := c.by[v]; by[k] {
			delete(by, k)
			by[gk] = true
		}
	}
}

// mergeRebuilds : un geste pour les reconstructions keys (même jeu de failles).
func mergeRebuilds(acc map[string]*actAcc, keys []string) *actAcc {
	first := acc[keys[0]]
	g := &actAcc{
		a: first.a, vulns: map[string]bool{}, targets: map[string]bool{}, replicas: map[string]int{}, via: map[string]int{},
		ecos: map[string]bool{}, pkgs: map[string]bool{}, managers: map[string]bool{}, base: first.base, kev: first.kev,
	}
	a := &g.a
	a.Targets, a.Links, a.Declared = nil, nil, nil
	a.Urgent, a.Priority, a.Relevant, a.DeclAmbiguous = false, 0, 0, false
	coolify := true
	for _, k := range keys {
		x := acc[k]
		g.absorb(x)
		coolify = coolify && x.a.Deploy != nil && x.a.Deploy.Manager == report.ManagerCoolify
	}
	for _, rel := range g.vulns {
		if rel {
			a.Relevant++
		}
	}
	slices.SortFunc(a.Projects, func(p, q string) int { return cmp.Compare(strings.ToLower(p), strings.ToLower(q)) })
	a.Projects = slices.Compact(a.Projects)
	// L'étape de redéploiement ne nomme un outil que s'il est le même partout et sans nom propre
	// à un projet (Coolify) ; sinon elle reste générale (un service compose nommerait le premier).
	if !coolify {
		a.Deploy = nil
	}
	a.Title = "Reconstruire " + strconv.Itoa(len(keys)) + " projets sur une base " + distroOf(a.Ecosystem) + " à jour"
	return g
}

// absorb ajoute au geste commun x une reconstruction y : failles, cibles, liens, dépôts.
func (x *actAcc) absorb(y *actAcc) {
	a := &x.a
	for v, rel := range y.vulns {
		x.vulns[v] = x.vulns[v] || rel
	}
	maps.Copy(x.targets, y.targets)
	for v := range y.kevs {
		x.kevs = addKey(x.kevs, v)
	}
	for v := range y.urgent {
		x.urgent = addKey(x.urgent, v)
	}
	for t := range y.exposed {
		x.exposed = addKey(x.exposed, t)
	}
	maps.Copy(x.ecos, y.ecos)
	maps.Copy(x.pkgs, y.pkgs)
	maps.Copy(x.managers, y.managers)
	a.Targets = append(a.Targets, y.a.Targets...)
	for _, l := range y.a.Links {
		if !hasLink(a.Links, l.URL) {
			a.Links = append(a.Links, l)
		}
	}
	a.Declared = append(a.Declared, y.a.Declared...)
	a.DeclAmbiguous = a.DeclAmbiguous || y.a.DeclAmbiguous
	a.Urgent = a.Urgent || y.a.Urgent
	a.Priority = max(a.Priority, y.a.Priority)
	x.users = append(x.users, y.users...)
	a.Projects = append(a.Projects, y.scope)
	x.absorbBuilds(y)
	if y.a.Project != "" && !slices.Contains(a.memberProjects, y.a.Project) {
		a.memberProjects = append(a.memberProjects, y.a.Project)
	}
}

// distroOf : « Debian » pour « Debian:12 ».
func distroOf(eco string) string {
	d, _, _ := strings.Cut(eco, ":")
	return cmp.Or(d, "système")
}

// sameBaseStep : l'étape qui dit quels projets partagent l'image de base.
func sameBaseStep(a *Action) []string {
	if len(a.Projects) < 2 {
		return nil
	}
	return []string{"Même image de base, mêmes paquets vulnérables : " + strings.Join(a.Projects, ", ") + ". Chacun se reconstruit de la même façon."}
}
