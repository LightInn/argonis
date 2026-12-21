package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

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

// ReplaceKubeCoverage enregistre le cluster que lit la machine reporter (nil : aucun). Rien
// n'est écrit quand rien ne change : une écriture, même sans effet, prend le verrou de la base.
func (s *Store) ReplaceKubeCoverage(ctx context.Context, reporter string, k *report.KubeCluster) error {
	var cluster, node, nodes, stored string
	err := s.db.QueryRowContext(ctx, `SELECT cluster, node, nodes, versions FROM kube_coverage WHERE reporter = ?`, reporter).Scan(&cluster, &node, &nodes, &stored)
	known := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if k == nil || k.Cluster == "" {
		if !known {
			return nil
		}
		_, err := s.exec(ctx, `DELETE FROM kube_coverage WHERE reporter = ?`, reporter)
		return err
	}
	versions := make([]string, 0, len(k.Versions))
	for _, n := range slices.Sorted(maps.Keys(k.Versions)) {
		versions = append(versions, n+"="+k.Versions[n])
	}
	want := []string{k.Cluster, k.Node, strings.Join(k.Nodes, "\n"), strings.Join(versions, "\n")}
	if known && slices.Equal(want, []string{cluster, node, nodes, stored}) {
		return nil
	}
	_, err = s.exec(ctx, `INSERT INTO kube_coverage(reporter, cluster, node, nodes, versions) VALUES (?, ?, ?, ?, ?)
ON CONFLICT(reporter) DO UPDATE SET cluster = excluded.cluster, node = excluded.node, nodes = excluded.nodes, versions = excluded.versions`,
		reporter, want[0], want[1], want[2], want[3])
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

// ClusterReader rend le nom de la machine qui lit déjà tout le cluster depuis un pod (le chart :
// kube_coverage sans nœud), pour le nœud node de ce cluster qu'envoie reporter ; "" s'il n'y en
// a pas. Une telle machine compte si elle n'est ni révoquée ni silencieuse (un chart désinstallé
// ne doit pas cacher les pods du nœud) et si, quand elle liste les nœuds, node en fait partie.
//
// Sur un agent k3s, l'Argonis du nœud ne peut pas le savoir seul : l'identité du kubelet ne
// liste que les pods de son nœud (autorisation Node), il ne voit pas le pod du chart. Le
// principal, lui, reçoit les deux inventaires.
func (s *Store) ClusterReader(ctx context.Context, reporter, cluster, node string, at time.Time) (string, error) {
	var found string
	err := s.each(ctx, `SELECT k.reporter, k.nodes, n.last_seen, n.interval_s FROM kube_coverage k JOIN nodes n ON n.name = k.reporter
WHERE n.revoked = 0 AND k.node = '' AND k.cluster = ? AND k.reporter != ? ORDER BY k.reporter`, func(r *sql.Rows) error {
		var name, nodes, seen string
		var interval int64
		if err := r.Scan(&name, &nodes, &seen, &interval); err != nil {
			return err
		}
		n := Node{LastSeen: ParseTime(seen), Interval: time.Duration(interval) * time.Second}
		if found != "" || n.Silent(at) {
			return nil
		}
		if nodes != "" && !slices.Contains(strings.Split(nodes, "\n"), node) {
			return nil
		}
		found = name
		return nil
	}, cluster, reporter)
	return found, err
}

// YieldedSources : pour un nœud dont une autre machine lit déjà tout le cluster
// (ClusterReader), les sources d'image de ses cibles présentes, et yielding vrai ; faux s'il
// garde ses pods. Le principal retire les pods d'un tel nœud (ingest) : sans ce filtre, il
// demanderait leurs images à chaque tour, et l'agent les analyserait chaque fois pour rien.
func (s *Store) YieldedSources(ctx context.Context, reporter string, at time.Time) (used map[string]bool, yielding bool, err error) {
	var cluster, node string
	err = s.db.QueryRowContext(ctx, `SELECT cluster, node FROM kube_coverage WHERE reporter = ?`, reporter).Scan(&cluster, &node)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && node == "") {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if reader, err := s.ClusterReader(ctx, reporter, cluster, node, at); err != nil || reader == "" {
		return nil, false, err
	}
	used = map[string]bool{}
	err = s.each(ctx, `SELECT source FROM targets WHERE node = ? AND present = 1`, func(r *sql.Rows) error {
		var src string
		err := r.Scan(&src)
		used[src] = true
		return err
	}, reporter)
	return used, true, err
}

// PodKey : ce qui désigne un conteneur de pod d'un cluster, quelle que soit la machine qui le
// rapporte (cluster, espace de noms, charge de travail, conteneur) ; "" pour un conteneur qui
// n'est pas d'un pod.
func PodKey(d *report.Deploy) string {
	if d == nil || d.Runtime != report.RuntimeKube || d.Namespace == "" || d.Workload == "" {
		return ""
	}
	return d.Cluster + "\x00" + d.Namespace + "\x00" + d.Workload + "\x00" + d.Container
}

// ReaderPods : les conteneurs de pods (PodKey) que la machine reader rapporte comme cibles
// présentes et dont elle a lu l'image. Un nœud ne cède que ceux-là : une machine qui se dit
// lectrice du cluster sans rapporter un pod (espace de noms ignoré, droits restreints, nom de
// cluster erroné) ne le fait pas disparaître, et un pod dont elle n'a pas pu lire l'image
// (absente du registre, importée à la main, registre privé sans pullSecrets : la cible est
// Unread) ou pas encore lue reste au nœud qui la lit, avec ses failles. Une relecture ratée
// après une lecture réussie garde l'inventaire précédent : le pod reste au lecteur.
func (s *Store) ReaderPods(ctx context.Context, reader string) (map[string]bool, error) {
	pods := map[string]bool{}
	err := s.each(ctx, `SELECT t.deploy FROM targets t JOIN sources src ON src.id = t.source
WHERE t.node = ? AND t.present = 1 AND t.kind = ? AND t.deploy != '' AND (src.error = '' OR src.pkg_count > 0)`, func(r *sql.Rows) error {
		var raw string
		if err := r.Scan(&raw); err != nil {
			return err
		}
		var d report.Deploy
		if json.Unmarshal([]byte(raw), &d) == nil {
			if k := PodKey(&d); k != "" {
				pods[k] = true
			}
		}
		return nil
	}, reader, KindContainer)
	return pods, err
}
