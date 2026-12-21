package store

import (
	"context"
	"database/sql"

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
