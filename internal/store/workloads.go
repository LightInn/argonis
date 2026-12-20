package store

import (
	"cmp"
	"slices"

	"github.com/LightInn/argonis/internal/report"
)

// Une charge de travail Kubernetes (Deployment, StatefulSet, DaemonSet, CronJob) est une
// seule chose à corriger, quel que soit le nombre de ses pods. Lue depuis le cluster (chart
// Helm), elle est déjà une seule cible. Lue nœud par nœud (Argonis en service sur chaque
// nœud), chaque nœud rapporte ses propres réplicas : la même charge devient une cible par
// nœud. L'écran et les gestes les rassemblent ; les cibles, leurs constats et leur suivi
// restent par nœud (rien ne change dans la base).

// WorkloadKey identifie une charge de travail Kubernetes indépendamment du nœud : cluster,
// espace de noms, charge, conteneur et image (deux nœuds en pleine mise à jour, l'un sur
// l'ancienne image, l'autre sur la nouvelle, restent deux cibles). "" hors Kubernetes.
func WorkloadKey(d *report.Deploy, image, digest string) string {
	if d == nil || d.Runtime != report.RuntimeKube || d.Workload == "" {
		return ""
	}
	return d.Cluster + "\x00" + d.Namespace + "\x00" + d.Workload + "\x00" + d.Container + "\x00" + cmp.Or(digest, image)
}

func (t *TargetSummary) workloadKey() string { return WorkloadKey(t.Deploy, t.Image, t.ImageDigest) }

// MergeReplicas rassemble les cibles d'une même charge de travail lue sur plusieurs nœuds :
// la première par identifiant la représente, avec la liste de ses nœuds (Nodes), et les
// autres disparaissent de la liste. Leurs paquets sont les mêmes (même image) : les
// compteurs de la représentante valent pour toutes. L'ordre des autres cibles est gardé.
func MergeReplicas(ts []TargetSummary) []TargetSummary {
	first := map[string]int{} // clé → indice de la représentante dans out
	out := make([]TargetSummary, 0, len(ts))
	for _, t := range ts {
		k := t.workloadKey()
		if k == "" {
			out = append(out, t)
			continue
		}
		i, seen := first[k]
		if !seen {
			first[k] = len(out)
			t.Nodes = []string{t.Node}
			out = append(out, t)
			continue
		}
		r := &out[i]
		r.Nodes = append(r.Nodes, t.Node)
		if t.ID < r.ID { // la représentante est toujours la même : la plus petite
			t.Nodes = r.Nodes
			*r = t
		}
	}
	for i := range out {
		if len(out[i].Nodes) < 2 {
			out[i].Nodes = nil
		} else {
			slices.Sort(out[i].Nodes)
			out[i].Nodes = slices.Compact(out[i].Nodes)
		}
	}
	return out
}

// replicaNodes : les nœuds où tourne la même charge de travail que t (t compris), triés ;
// nil si elle n'est que sur un nœud.
func replicaNodes(t TargetSummary, all []TargetSummary) []string {
	k := t.workloadKey()
	if k == "" {
		return nil
	}
	var nodes []string
	for i := range all {
		if all[i].workloadKey() == k {
			nodes = append(nodes, all[i].Node)
		}
	}
	slices.Sort(nodes)
	nodes = slices.Compact(nodes)
	if len(nodes) < 2 {
		return nil
	}
	return nodes
}
