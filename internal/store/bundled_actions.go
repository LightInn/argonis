package store

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/services"
)

// Composants de la distribution Kubernetes (coredns, traefik, metrics-server, local-path,
// servicelb ; les charts rke2-*) : k3s et RKE2 les déploient et les réécrivent eux-mêmes (voir
// collector/bundled.go). Changer leur image ou leur release ne tiendrait pas au redémarrage
// suivant : leurs failles se rangent sous le geste de la distribution du cluster, celui du
// service k3s de ses nœuds (« service|k8s:<cluster>|k3s »), et ne forment plus de geste d'image.

// componentOf : la distribution (k3s, rke2) et le composant d'un pod qui en est un, sur preuve
// (proven) ou seulement à son image (voir report.BundledImage).
func componentOf(f *Finding) (distro, component string, proven bool) {
	if f.Kind != KindContainer {
		return "", "", false
	}
	distro, component = report.BundledComponent(f.Deploy)
	proven = distro != ""
	if !proven {
		distro, component = report.BundledImage(f.Deploy, f.Image)
	}
	if distro == "" {
		return "", "", false
	}
	return distro, cmpOr(component, workloadName(f.Deploy.Workload)), proven
}

// bundledOf : la distribution et le composant d'un pod qui en est un. Reconnu à sa seule image,
// il ne l'est que si la distribution est prouvée dans son cluster (provenDistros) : sinon, un
// coredns de RKE1 ferait proposer d'installer k3s.
func bundledOf(sn *snapshot, f *Finding) (distro, component string, ok bool) {
	distro, component, proven := componentOf(f)
	if distro == "" || (!proven && !sn.provenDistros()[distroWhere(f.Node, ClusterOf(f.Deploy))+"|"+distro]) {
		return "", "", false
	}
	return distro, component, true
}

// distroWhere : le cluster d'un pod ou d'un nœud (« k8s:prod »), sa machine s'il n'est pas nommé.
func distroWhere(node, cluster string) string {
	if cluster != "" {
		return "k8s:" + cluster
	}
	return node
}

// provenDistros : les distributions prouvées par cluster (« k8s:prod|k3s ») : un composant
// reconnu sur preuve (Addon, répartiteur, chart repackagé, chart rke2-*), ou le service k3s d'un
// de ses nœuds. Calculé une fois par instantané.
func (sn *snapshot) provenDistros() map[string]bool {
	sn.distrosOnce.Do(func() {
		sn.distros = map[string]bool{}
		for i := range sn.targets {
			t := &sn.targets[i].Target
			if d, _ := report.BundledComponent(t.Deploy); d != "" && t.Kind == KindContainer {
				sn.distros[distroWhere(t.Node, ClusterOf(t.Deploy))+"|"+d] = true
			}
			if t.Kind == KindHost && slices.ContainsFunc(sn.services[t.ID], func(h HostService) bool { return h.Name == services.IDK3s }) {
				sn.distros[distroWhere(t.Node, NodeCluster(t.Kind, t.Deploy))+"|"+report.ManagerK3s] = true
			}
		}
	})
	return sn.distros
}

// bundledKey : le geste de la distribution du cluster d'un composant.
func bundledKey(sn *snapshot, f *Finding) (string, bool) {
	distro, _, ok := bundledOf(sn, f)
	if !ok {
		return "", false
	}
	return ActService + "|" + distroWhere(f.Node, ClusterOf(f.Deploy)) + "|" + distro, true
}

func workloadName(w string) string {
	_, name, _ := strings.Cut(w, "/")
	return cmpOr(name, w)
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// distroAcc : ce que le geste d'une distribution corrige, composant par composant.
type distroAcc struct {
	distro, cluster string
	comps           map[string]map[string]bool // composant → failles
	pods            map[string]bool            // cibles des composants (les autres sont des nœuds)
	own             []string                   // versions corrigées des failles de la distribution elle-même
}

// addBundled range le constat d'un composant sous le geste de sa distribution.
func (x *actAcc) addBundled(f *Finding, distro, comp string) {
	if x.dist == nil {
		x.dist = &distroAcc{distro: distro, cluster: ClusterOf(f.Deploy), comps: map[string]map[string]bool{}, pods: map[string]bool{}}
	}
	if x.dist.comps[comp] == nil {
		x.dist.comps[comp] = map[string]bool{}
	}
	x.dist.comps[comp][f.VulnID] = true
	x.dist.pods[f.TargetID] = true
}

// addOwnFix note une version corrigée d'une faille de k3s lui-même : la version visée du geste ne
// se tire que d'elles (une version corrigée de traefik n'est pas une version de k3s).
func (x *actAcc) addOwnFix(fixed string) {
	if x.dist == nil {
		x.dist = &distroAcc{comps: map[string]map[string]bool{}, pods: map[string]bool{}}
	}
	for _, v := range strings.Split(fixed, ", ") {
		if v != "" && !slices.Contains(x.dist.own, v) {
			x.dist.own = append(x.dist.own, v)
		}
	}
}

// fixesFor : les versions corrigées qui comptent pour la version visée du geste d'un service.
func (x *actAcc) fixesFor() []string {
	if x.dist != nil {
		return x.dist.own
	}
	return x.fixes
}

// hasComponents : le geste corrige des composants de la distribution.
func (x *actAcc) hasComponents() bool { return x.dist != nil && len(x.dist.comps) > 0 }

// nodeTargets : les cibles du geste qui sont des nœuds (pas des pods de composants).
func (x *actAcc) nodeTargets() []ActionTarget {
	if x.dist == nil {
		return x.a.Targets
	}
	out := make([]ActionTarget, 0, len(x.a.Targets))
	for _, t := range x.a.Targets {
		if !x.dist.pods[t.ID] {
			out = append(out, t)
		}
	}
	return out
}

// componentsLabel : « traefik et coredns (12 failles) », les composants qui en ont le plus d'abord.
func (x *actAcc) componentsLabel() string {
	names := slices.Collect(maps.Keys(x.dist.comps))
	slices.SortFunc(names, func(p, q string) int {
		if n, m := len(x.dist.comps[p]), len(x.dist.comps[q]); n != m {
			return m - n
		}
		return strings.Compare(p, q)
	})
	vulns := map[string]bool{}
	for _, vs := range x.dist.comps {
		maps.Copy(vulns, vs)
	}
	return listNames(names) + " (" + plural(len(vulns), "faille") + ")"
}

func plural(n int, word string) string {
	if n > 1 {
		return strconv.Itoa(n) + " " + word + "s"
	}
	return strconv.Itoa(n) + " " + word
}

// k8sDistroLabel : le nom de la distribution, tel qu'elle s'écrit.
func k8sDistroLabel(distro string) string {
	if distro == report.ManagerRKE2 {
		return "RKE2"
	}
	return "k3s"
}

// describeBundled : le geste d'une distribution dont aucun nœud n'envoie son inventaire (le
// chart Helm lit le cluster, ou RKE2) : sa version n'est pas connue, il ne dit que les composants.
func describeBundled(a *Action, x *actAcc) {
	d := x.dist
	if d == nil {
		return
	}
	where := ""
	if d.cluster != "" {
		a.Project = d.cluster
		where = " du cluster " + d.cluster
	}
	a.Title = "Monter " + k8sDistroLabel(d.distro) + where + " : corrige " + x.componentsLabel()
}

// componentsStep : pourquoi les composants se corrigent par la distribution.
func componentsStep(x *actAcc) string {
	label := k8sDistroLabel(x.dist.distro)
	how := "manifestes de /var/lib/rancher/k3s/server/manifests et charts HelmChart"
	if x.dist.distro == report.ManagerRKE2 {
		how = "charts rke2-* de /var/lib/rancher/rke2/server/manifests"
	}
	return "Composants livrés par " + label + " : " + x.componentsLabel() + ". " + label + " les redéploie à chaque démarrage (" + how +
		") : changer leur image ou leur release ne tiendrait pas. Une version plus récente " + ofLabel(label) + " embarque les leurs ; ses notes de version donnent celle de chacun."
}

// distroSteps : les étapes du geste de k3s (ses nœuds, et les composants qu'il corrige), ou d'une
// distribution dont seuls les composants sont connus. ok faux pour tout autre service.
func distroSteps(a *Action, x *actAcc) ([]string, bool) {
	if x.dist != nil {
		// La fiche d'une machine qui porte des composants du cluster montre son geste, même
		// quand la machine n'est pas reconnue comme nœud (rapport sans HostDeploy).
		for _, t := range a.Targets {
			if h := t.Node + "/host"; t.Node != "" && !slices.Contains(a.onHosts, h) {
				a.onHosts = append(a.onHosts, h)
			}
		}
	}
	switch h := x.svc; {
	case h == nil:
		if !x.hasComponents() {
			return nil, false
		}
		return bundledSteps(x), true
	case h.Name == services.IDK3s && a.Service != nil:
		return append(stateSteps(h, a.Service), k3sSteps(a, x, h)...), true
	}
	return nil, false
}

// bundledSteps : les étapes du geste d'une distribution dont la version n'est pas connue.
func bundledSteps(x *actAcc) []string {
	label := k8sDistroLabel(x.dist.distro)
	steps := []string{
		componentsStep(x),
		"Argonis ne connaît pas la version " + ofLabel(label) + " de ce cluster : aucun de ses nœuds ne la dit (installé sur un nœud, Argonis la lit dans le binaire de son service). kubectl get nodes la donne pour chacun.",
	}
	if x.dist.distro == report.ManagerRKE2 {
		return append(steps,
			"Monter RKE2 vers la dernière version publiée de sa branche : sur chaque serveur un par un, puis sur les agents, relancer le script d'installation "+
				"(curl -sfL https://get.rke2.io | INSTALL_RKE2_VERSION=<version> sh -) et redémarrer rke2-server ou rke2-agent. "+
				"Avec le system-upgrade-controller, un Plan pour les serveurs et un pour les agents le font pour tout le cluster.",
			noteK3sRestart)
	}
	return append(steps, k3sUpgradeStep("la dernière version publiée de k3s pour sa branche", ""), noteK3sRestart)
}

// k3sUpgradeStep : la mise à jour de k3s, nœud par nœud, vers target.
// version : celle à poser dans la commande, "" si elle reste à choisir.
func k3sUpgradeStep(target, version string) string {
	if version == "" {
		version = "<version>"
	}
	return "Mettre à jour les serveurs (plan de contrôle) un par un, puis les agents : relancer sur chaque nœud le script d'installation avec les mêmes options qu'à l'installation, " +
		"en fixant INSTALL_K3S_VERSION à " + target + " (curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION=" + version + " sh -s - <options du nœud>). " +
		"Avec le system-upgrade-controller, un Plan pour les serveurs et un pour les agents le font pour tout le cluster."
}

const noteK3sRestart = "Le service de chaque nœud redémarre ; ses pods continuent de tourner. Vider le nœud d'abord (kubectl drain) si vos charges le demandent."

// joinDistroNodes : un cluster dont les composants ont des failles reçoit le geste de k3s même
// quand k3s lui-même n'en a pas : ses nœuds (et leur version) s'y joignent.
func joinDistroNodes(acc map[string]*actAcc, h *HostService, t TargetSummary) bool {
	if !h.clusterWide() || h.Name != services.IDK3s {
		return false
	}
	x, ok := acc[serviceKey(h)]
	if !ok || !x.hasComponents() {
		return false
	}
	x.joinCluster(h, t)
	return true
}
