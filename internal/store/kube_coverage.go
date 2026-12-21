package store

import (
	"context"
	"database/sql"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/services"
)

// Nœuds d'un cluster sans Argonis. Installé sur un nœud, Argonis ne lit que les pods de ce
// nœud : un nœud sans Argonis est un trou silencieux, ses pods n'existent pour personne. Chaque
// machine dit quel cluster elle lit et depuis quel nœud ; un nœud serveur donne en plus la liste
// de tous les nœuds (report.KubeCluster). Un nœud de cette liste qu'aucune machine ne lit est
// nommé, dans la vue de flotte et par un geste d'entretien. Un Argonis qui lit tout le cluster
// (chart Helm) voit les pods de chaque nœud : son cluster n'a pas de trou.

const kubeCoverageSchema = `
CREATE TABLE IF NOT EXISTS kube_coverage (
	reporter TEXT PRIMARY KEY,
	cluster TEXT NOT NULL,
	node TEXT NOT NULL DEFAULT '',
	nodes TEXT NOT NULL DEFAULT '',
	versions TEXT NOT NULL DEFAULT ''
);
`

// ReplaceKubeCoverage enregistre le cluster que lit la machine reporter (nil : aucun).
func (s *Store) ReplaceKubeCoverage(ctx context.Context, reporter string, k *report.KubeCluster) error {
	if k == nil || k.Cluster == "" {
		_, err := s.db.ExecContext(ctx, `DELETE FROM kube_coverage WHERE reporter = ?`, reporter)
		return err
	}
	versions := make([]string, 0, len(k.Versions))
	for _, n := range slices.Sorted(maps.Keys(k.Versions)) {
		versions = append(versions, n+"="+k.Versions[n])
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO kube_coverage(reporter, cluster, node, nodes, versions) VALUES (?, ?, ?, ?, ?)
ON CONFLICT(reporter) DO UPDATE SET cluster = excluded.cluster, node = excluded.node, nodes = excluded.nodes, versions = excluded.versions
WHERE cluster IS NOT excluded.cluster OR node IS NOT excluded.node OR nodes IS NOT excluded.nodes OR versions IS NOT excluded.versions`,
		reporter, k.Cluster, k.Node, strings.Join(k.Nodes, "\n"), strings.Join(versions, "\n"))
	return err
}

// clusterNode : un nœud d'un cluster et la version de son kubelet (« v1.33.1+k3s1 »).
type clusterNode struct{ name, version string }

// clusterVersions : par cluster, la version du kubelet de chaque nœud listé par un nœud serveur.
func (s *Store) clusterVersions(ctx context.Context) (map[string]map[string]string, error) {
	by := map[string]map[string]string{}
	err := s.each(ctx, `SELECT k.cluster, k.versions FROM kube_coverage k JOIN nodes n ON n.name = k.reporter WHERE n.revoked = 0 AND k.versions != ''`, func(r *sql.Rows) error {
		var cluster, versions string
		if err := r.Scan(&cluster, &versions); err != nil {
			return err
		}
		if by[cluster] == nil {
			by[cluster] = map[string]string{}
		}
		for line := range strings.SplitSeq(versions, "\n") {
			if n, v, ok := strings.Cut(line, "="); ok && n != "" && v != "" {
				by[cluster][n] = v
			}
		}
		return nil
	})
	return by, err
}

// k3sClusterNodes ajoute au geste de k3s d'un cluster ses nœuds qui n'envoient pas d'inventaire
// (agents sans Argonis), avec leur version (by : clusterVersions) : eux aussi sont à monter.
//
// Le geste d'une distribution dont aucun nœud n'envoie son inventaire (chart Helm seul) prend de
// même tous ses nœuds : la liste qu'en donne le chart est la seule source de sa version.
func k3sClusterNodes(acc map[string]*actAcc, by map[string]map[string]string) {
	for _, x := range acc {
		switch h := x.svc; {
		case h != nil && h.Name == services.IDK3s && h.clusterWide():
			x.others = otherNodes(x, by[h.Cluster])
		case h == nil && x.dist != nil && x.dist.cluster != "":
			x.others = otherNodes(x, distroVersions(by[x.dist.cluster], x.dist.distro))
		}
	}
}

// distroVersions : les versions de kubelet qui sont celles de la distribution (« +k3s1 »,
// « +rke2r1 ») : un cluster du même nom sous une autre distribution ne donne pas sa version.
func distroVersions(versions map[string]string, distro string) map[string]string {
	out := map[string]string{}
	for n, v := range versions {
		if strings.Contains(v, "+"+distro) {
			out[n] = v
		}
	}
	return out
}

// otherNodes : les nœuds de versions qui ne sont pas des cibles du geste, triés.
func otherNodes(x *actAcc, versions map[string]string) []clusterNode {
	known := map[string]bool{}
	for _, t := range x.nodeTargets() {
		known[t.Name], known[t.Node] = true, true
	}
	var out []clusterNode
	for _, n := range slices.Sorted(maps.Keys(versions)) {
		if !known[n] {
			out = append(out, clusterNode{n, versions[n]})
		}
	}
	return out
}

// UncoveredCluster : un cluster dont des nœuds n'ont pas d'Argonis.
type UncoveredCluster struct {
	Cluster string
	Nodes   []string // tous ses nœuds, tels que les liste un nœud serveur
	Sending []string // ceux dont un Argonis lit les pods
	Missing []string // les autres : leurs pods ne sont vus par personne
}

// UncoveredNodes : les clusters dont un nœud n'a pas d'Argonis, par nom ; rien pour un accès
// limité à un dossier.
func (s *Store) UncoveredNodes(ctx context.Context, sc Scope) ([]UncoveredCluster, error) {
	if sc.Limited {
		return nil, nil
	}
	by, err := s.coverage(ctx)
	if err != nil || len(by) == 0 {
		return nil, err
	}
	// Un secondaire plus ancien ne dit pas son nœud : une machine enregistrée du même nom le lit.
	machines := map[string]bool{}
	err = s.each(ctx, `SELECT name FROM nodes WHERE revoked = 0`, func(r *sql.Rows) error {
		var n string
		if err := r.Scan(&n); err != nil {
			return err
		}
		machines[n] = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	var out []UncoveredCluster
	for name, c := range by {
		if u, ok := c.uncovered(name, machines); ok {
			out = append(out, u)
		}
	}
	slices.SortFunc(out, func(a, b UncoveredCluster) int { return strings.Compare(a.Cluster, b.Cluster) })
	return out, nil
}

// clusterCov : ce que les machines disent d'un cluster.
type clusterCov struct {
	listed, reading map[string]bool // nœuds listés par un nœud serveur ; nœuds lus
	whole           bool            // un Argonis lit tout le cluster (chart Helm)
}

// coverage : par cluster, ce qu'en disent les machines enregistrées.
func (s *Store) coverage(ctx context.Context) (map[string]*clusterCov, error) {
	by := map[string]*clusterCov{}
	err := s.each(ctx, `SELECT k.cluster, k.node, k.nodes FROM kube_coverage k JOIN nodes n ON n.name = k.reporter WHERE n.revoked = 0`, func(r *sql.Rows) error {
		var cluster, node, nodes string
		if err := r.Scan(&cluster, &node, &nodes); err != nil {
			return err
		}
		c := by[cluster]
		if c == nil {
			c = &clusterCov{listed: map[string]bool{}, reading: map[string]bool{}}
			by[cluster] = c
		}
		c.whole = c.whole || node == ""
		c.reading[node] = true
		for n := range strings.SplitSeq(nodes, "\n") {
			c.listed[n] = n != ""
		}
		return nil
	})
	return by, err
}

// uncovered : le cluster, s'il a des nœuds listés que personne ne lit.
func (c *clusterCov) uncovered(name string, machines map[string]bool) (UncoveredCluster, bool) {
	u := UncoveredCluster{Cluster: name}
	if c.whole {
		return u, false
	}
	for n, ok := range c.listed {
		switch {
		case !ok:
		case c.reading[n] || machines[n]:
			u.Nodes, u.Sending = append(u.Nodes, n), append(u.Sending, n)
		default:
			u.Nodes, u.Missing = append(u.Nodes, n), append(u.Missing, n)
		}
	}
	slices.Sort(u.Nodes)
	slices.Sort(u.Sending)
	slices.Sort(u.Missing)
	return u, len(u.Missing) > 0
}

// MachineUnwatched : rôle, dans la vue de flotte, d'un nœud de cluster sans Argonis.
const MachineUnwatched = "nœud sans Argonis"

// InstallScript : l'adresse du script d'installation (commande d'ajout d'une machine).
const InstallScript = "https://raw.githubusercontent.com/LightInn/argonis/main/install.sh"

// JoinHint : la commande d'ajout d'un secondaire, jeton à créer dans Réglages, Machines.
const JoinHint = "curl -fsSL " + InstallScript + " | sudo sh -s -- secondaire --token <jeton>"

// Summary : la phrase de la vue de flotte, par exemple « Cluster prod : 3 nœuds, 2 envoient ;
// worker-3 n'a pas d'Argonis : ses pods ne sont pas vus ».
func (u UncoveredCluster) Summary() string {
	s := "Cluster " + u.Cluster + " : " + plural(len(u.Nodes), "nœud") + ", "
	switch len(u.Sending) {
	case 0:
		s += "aucun n'envoie"
	case 1:
		s += "1 envoie"
	default:
		s += strconv.Itoa(len(u.Sending)) + " envoient"
	}
	if len(u.Missing) == 1 {
		return s + " ; " + u.Missing[0] + " n'a pas d'Argonis : ses pods ne sont pas vus."
	}
	return s + " ; " + listNames(u.Missing) + " n'ont pas d'Argonis : leurs pods ne sont pas vus."
}

// addUnwatched ajoute à la flotte les nœuds de cluster sans Argonis. Restreinte à un dossier,
// seulement ceux d'un cluster dont une machine du dossier porte des pods.
func (s *Store) addUnwatched(ctx context.Context, by map[string]*Machine, order *[]string, scoped bool) error {
	us, err := s.UncoveredNodes(ctx, ScopeOf(ctx))
	if err != nil {
		return err
	}
	for _, u := range us {
		if scoped && !clusterIn(by, u.Cluster) {
			continue
		}
		for _, n := range u.Missing {
			if by[n] != nil {
				continue
			}
			by[n] = &Machine{Name: n, Role: MachineUnwatched, Clusters: []string{u.Cluster}, Kube: true, Unwatched: true}
			*order = append(*order, n)
		}
	}
	return nil
}

func clusterIn(by map[string]*Machine, cluster string) bool {
	for _, m := range by {
		if slices.Contains(m.Clusters, cluster) {
			return true
		}
	}
	return false
}

// PodClusters : les clusters qu'un Argonis lit depuis un pod (chart Helm : aucun nœud
// rapporteur), chacun avec ses nœuds tels que le pod les liste. Le contrôle d'intrusion ne
// les atteint pas d'ici : ni leurs fichiers ni leur réseau ne sont visibles du pod. Rien pour un
// accès limité à un dossier.
func (s *Store) PodClusters(ctx context.Context, sc Scope) (map[string][]string, error) {
	by := map[string][]string{}
	if sc.Limited {
		return by, nil
	}
	err := s.each(ctx, `SELECT k.cluster, k.nodes FROM kube_coverage k JOIN nodes n ON n.name = k.reporter
WHERE n.revoked = 0 AND k.node = '' AND k.nodes != ''`, func(r *sql.Rows) error {
		var cluster, nodes string
		if err := r.Scan(&cluster, &nodes); err != nil {
			return err
		}
		for n := range strings.SplitSeq(nodes, "\n") {
			if n != "" && !slices.Contains(by[cluster], n) {
				by[cluster] = append(by[cluster], n)
			}
		}
		return nil
	})
	for _, ns := range by {
		slices.Sort(ns)
	}
	return by, err
}
