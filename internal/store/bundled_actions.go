package store

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/LightInn/argonis/internal/intel"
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
	// Sans nœud qui envoie son inventaire (distro_targets.go) : la version la plus ancienne de ses
	// nœuds, la dernière de leur branche, ce qu'Argonis en sait, et ses clusters (un geste peut
	// en réunir plusieurs dans le même cas).
	current, target string
	state           int
	clusters        []clusterNodes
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
// chart Helm lit le cluster, ou RKE2), selon ce qu'Argonis en sait (distro_targets.go).
func describeBundled(a *Action, x *actAcc) {
	d := x.dist
	if d == nil {
		return
	}
	label := k8sDistroLabel(d.distro)
	where := ""
	if names := d.clusterNames(); len(names) > 1 {
		a.Project, a.memberProjects = names[0], names
		where = " des clusters " + listNames(names)
	} else if d.cluster != "" {
		a.Project = d.cluster
		where = " du cluster " + d.cluster
		if n := len(x.others); n > 1 {
			where += " (" + strconv.Itoa(n) + " nœuds)"
		}
	}
	switch {
	case d.state == distroUnknownVersion:
		a.Title = "Donner la version " + ofLabel(label) + where + " : sans elle, Argonis ne peut pas évaluer " + d.componentNames()
	case d.state == distroUnknownLatest:
		a.Title = label + " " + d.current + where + " : dernière version publiée inconnue, Argonis ne peut pas évaluer " + d.componentNames()
	case d.target != "":
		a.Title = "Monter " + label + " " + d.current + " → " + d.target + where + " : corrige " + x.componentsLabel()
	default:
		// Distribution d'un cluster sans nom, ou geste hors du chemin des clusters.
		a.Title = "Monter " + label + where + " : corrige " + x.componentsLabel()
	}
}

// oldestNode : la plus ancienne version de kubelet des nœuds du geste sans Argonis ("" : aucune).
func (x *actAcc) oldestNode() string {
	oldest := ""
	for _, o := range x.others {
		if c, ok := intel.CompareVersions(strings.TrimPrefix(o.version, "v"), strings.TrimPrefix(oldest, "v")); oldest == "" || (ok && c < 0) {
			oldest = o.version
		}
	}
	return oldest
}

// nodeVersions : « prod-agent (v1.34.6+k3s1), prod-srv (v1.35.0+k3s1) ».
func (x *actAcc) nodeVersions() string {
	parts := make([]string, 0, len(x.others))
	for _, o := range x.others {
		parts = append(parts, o.name+" ("+o.version+")")
	}
	return strings.Join(parts, ", ")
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

// bundledSteps : les étapes du geste d'une distribution dont aucun nœud n'envoie son inventaire,
// selon ce qu'Argonis sait de sa version et de la dernière publiée (distro_targets.go).
func bundledSteps(x *actAcc) []string {
	d := x.dist
	label := k8sDistroLabel(d.distro)
	if d.state == distroUnknownVersion {
		return []string{
			"Composants livrés par " + label + " : " + d.componentNames() + ". Leurs failles se corrigent en montant " + label +
				", s'il existe une version plus récente que celle du cluster : sans cette version, Argonis ne peut pas le dire, et ne compte aucune faille corrigée.",
			"Pour la donner à Argonis : il la lit dans la liste des nœuds (version du kubelet) quand il lit le cluster depuis un pod qui peut lister les nœuds. " +
				"Montez le chart d'Argonis (helm upgrade … --reuse-values : son rôle l'accorde), ou ajoutez le droit list sur nodes au ClusterRole qui le fait tourner.",
			"Ou installez Argonis sur un nœud serveur : il lit la version dans le binaire de " + label + ".",
			"En attendant, kubectl get nodes -o wide donne la version de chaque nœud, à comparer à la dernière de sa branche (" + channelPage(d.distro) + ").",
		}
	}
	steps := []string{componentsStep(x), versionsStep(x)}
	if d.state == distroUnknownLatest {
		steps[0] = "Composants livrés par " + label + " : " + d.componentNames() + ". " + label + " les redéploie à chaque démarrage : une version plus récente " + ofLabel(label) +
			" embarque les leurs. Argonis ne compte aucune faille corrigée tant qu'il ne sait pas s'il en existe une."
		steps = append(steps, "Argonis lit chaque jour les versions publiées "+ofLabel(label)+" ("+channelPage(d.distro)+") et ne les a pas : "+
			"réglage « Vérifier s'il existe une version plus récente » coupé, ou serveur injoignable. Comparez "+d.current+" à la dernière de la branche "+k8sBranch(d.current)+" sur cette page.")
		return append(steps, upgradeStep(d.distro, "la dernière version publiée de la branche "+k8sBranch(d.current), channelEnv(d.distro, k8sBranch(d.current))), noteK3sRestart)
	}
	if d.target != "" {
		if k8sBranch(d.target) == k8sBranch(d.current) {
			steps = append(steps, "Dernière version publiée de la branche "+k8sBranch(d.current)+" : "+d.target+" (canal v"+k8sBranch(d.current)+" de "+channelPage(d.distro)+").")
		} else {
			steps = append(steps, "La branche "+k8sBranch(d.current)+" n'a pas de canal publié : le canal stable donne "+d.target+
				", un changement de version de Kubernetes, à préparer avec ses notes de version (API retirées).")
		}
		return append(steps, upgradeStep(d.distro, d.target, versionEnv(d.distro, d.target)), noteK3sRestart)
	}
	return append(steps, upgradeStep(d.distro, "la dernière version publiée de sa branche", ""), noteK3sRestart)
}

// versionsStep : la version des nœuds de chaque cluster du geste, telle que la liste des nœuds
// la donne pour leur kubelet.
func versionsStep(x *actAcc) string {
	d := x.dist
	label := k8sDistroLabel(d.distro)
	if d.current == "" {
		return "Argonis ne connaît pas la version " + ofLabel(label) + " de ce cluster : aucun de ses nœuds ne la dit. kubectl get nodes la donne pour chacun."
	}
	if len(d.clusters) <= 1 {
		return label + " sur les nœuds du cluster " + d.cluster + " : " + x.nodeVersions() + " ; version la plus ancienne : " + d.current + ", celle que la liste des nœuds donne pour son kubelet."
	}
	parts := make([]string, 0, len(d.clusters))
	for _, c := range d.clusters {
		nodes := make([]string, 0, len(c.nodes))
		for _, o := range c.nodes {
			nodes = append(nodes, o.name+" ("+o.version+")")
		}
		parts = append(parts, c.cluster+" : "+strings.Join(nodes, ", "))
	}
	slices.Sort(parts)
	return label + " sur les nœuds de chaque cluster, " + strings.Join(parts, " ; ") + ". La plus ancienne de chacun est " + d.current +
		", celle que la liste des nœuds donne pour son kubelet : un geste pour tous, à faire cluster par cluster."
}

// channelPage : le serveur de canaux d'une distribution.
func channelPage(distro string) string {
	if distro == report.ManagerRKE2 {
		return "https://update.rke2.io/v1-release/channels"
	}
	return "https://update.k3s.io/v1-release/channels"
}

// versionEnv, channelEnv : la variable du script d'installation qui vise une version ou une branche.
func versionEnv(distro, v string) string {
	if distro == report.ManagerRKE2 {
		return "INSTALL_RKE2_VERSION=" + v
	}
	return "INSTALL_K3S_VERSION=" + v
}

func channelEnv(distro, branch string) string {
	if branch == "" {
		return ""
	}
	if distro == report.ManagerRKE2 {
		return "INSTALL_RKE2_CHANNEL=v" + branch
	}
	return "INSTALL_K3S_CHANNEL=v" + branch
}

// upgradeStep : la mise à jour de la distribution vers target (env : la variable du script).
func upgradeStep(distro, target, env string) string {
	if distro != report.ManagerRKE2 {
		return k3sUpgradeStep(target, env)
	}
	if env == "" {
		env = "INSTALL_RKE2_VERSION=<version>"
	}
	return "Monter RKE2 vers " + target + " : sur chaque serveur un par un, puis sur les agents, relancer le script d'installation " +
		"(curl -sfL https://get.rke2.io | " + env + " sh -) et redémarrer rke2-server ou rke2-agent. " +
		"Avec le system-upgrade-controller, un Plan pour les serveurs et un pour les agents le font pour tout le cluster."
}

// k8sBranch : la branche de Kubernetes d'une version (« v1.34.6+k3s1 » → « 1.34 »), "" sinon.
func k8sBranch(v string) string {
	parts := strings.SplitN(strings.TrimPrefix(v, "v"), ".", 3)
	if len(parts) < 3 || parts[0] == "" || parts[1] == "" || strings.Trim(parts[0]+parts[1], "0123456789") != "" {
		return ""
	}
	return parts[0] + "." + parts[1]
}

// k3sUpgradeStep : la mise à jour de k3s, nœud par nœud, vers target. env : la variable à poser
// pour le script (k3sTargetVersion), "" si la version reste à choisir.
func k3sUpgradeStep(target, env string) string {
	if env == "" {
		env = "INSTALL_K3S_VERSION=<version>"
	}
	return "Mettre à jour les serveurs (plan de contrôle) un par un, puis les agents : relancer sur chaque nœud le script d'installation avec les mêmes options qu'à l'installation, " +
		"en visant " + target + " (curl -sfL https://get.k3s.io | " + env + " sh -s - <options du nœud>). " +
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
