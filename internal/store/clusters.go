package store

import (
	"cmp"
	"context"
	"database/sql"
	"regexp"

	"github.com/LightInn/argonis/internal/report"
)

// Plusieurs clusters Kubernetes : deux clusters ont souvent les mêmes espaces de noms
// (« prod », « kube-system »), donc les mêmes projets. Tant qu'un seul cluster est connu,
// rien ne change ; dès qu'il y en a deux, le projet d'un pod est suivi de son cluster
// (« boutique (prod-eu) »), pour que Projets, les gestes et les filtres ne les mélangent pas.

// ClusterOf rend le cluster Kubernetes d'une cible ("" : pas un pod, ou cluster inconnu).
func ClusterOf(d *report.Deploy) string {
	if d == nil || d.Runtime != report.RuntimeKube {
		return ""
	}
	return d.Cluster
}

// NodeCluster rend le cluster Kubernetes dont une machine (cible hôte) est un nœud : Argonis
// installé sur un nœud k3s le note sur l'hôte (report.Report.HostDeploy). "" : pas un nœud, ou
// pas une machine.
func NodeCluster(kind string, d *report.Deploy) string {
	if kind != KindHost || d == nil || d.Runtime == report.RuntimeKube {
		return ""
	}
	return d.Cluster
}

// clusterProject : le projet d'un pod suivi de son cluster.
func clusterProject(project, cluster string) string {
	if project == "" || cluster == "" {
		return project
	}
	return project + " (" + cluster + ")"
}

// qualifyProjects suffixe le projet des pods de leur cluster quand les cibles en comptent
// plusieurs.
func qualifyProjects(ts []targetRow) {
	nameClusters(ts)
	clusters := map[string]bool{}
	for i := range ts {
		if c := ClusterOf(ts[i].Deploy); c != "" {
			clusters[c] = true
		}
	}
	if len(clusters) < 2 {
		return
	}
	for i := range ts {
		ts[i].Project = clusterProject(ts[i].Project, ClusterOf(ts[i].Deploy))
	}
}

// clusterPrint : l'empreinte qui tient lieu de nom à un cluster sans ARGONIS_CLUSTER_NAME.
var clusterPrint = regexp.MustCompile(`^k8s-[0-9a-f]{8}$`)

// nameClusters donne un nom lisible (« cluster de srv-a ») aux clusters qui n'ont que leur empreinte :
// sa première machine connue, sinon celle qui rapporte ses pods. L'empreinte reste l'identifiant :
// projets, règles de dossier et décisions s'y réfèrent.
func nameClusters(ts []targetRow) {
	type best struct {
		host bool
		node string
	}
	names := map[string]best{}
	clusterOf := func(t *targetRow) string { return cmp.Or(ClusterOf(t.Deploy), NodeCluster(t.Kind, t.Deploy)) }
	for i := range ts {
		c := clusterOf(&ts[i])
		if !clusterPrint.MatchString(c) {
			continue
		}
		b, seen := names[c]
		n := best{ts[i].Kind == KindHost, ts[i].Node}
		if !seen || n.host && !b.host || n.host == b.host && n.node < b.node {
			names[c] = n
		}
	}
	labels := make(map[string]string, len(names))
	for c, b := range names {
		labels[c] = "cluster de " + b.node
	}
	for i := range ts {
		ts[i].ClusterName = labels[clusterOf(&ts[i])]
	}
}

// multiCluster dit si les cibles présentes viennent de plusieurs clusters (pour une cible
// chargée seule, hors de l'instantané).
func (s *Store) multiCluster(ctx context.Context) (bool, error) {
	clusters := map[string]bool{}
	err := s.each(ctx, `SELECT DISTINCT deploy FROM targets WHERE present = 1 AND kind = 'container' AND deploy <> ''`, func(r *sql.Rows) error {
		var raw string
		if err := r.Scan(&raw); err != nil {
			return err
		}
		if c := ClusterOf(parseDeploy(raw)); c != "" {
			clusters[c] = true
		}
		return nil
	})
	return len(clusters) > 1, err
}
