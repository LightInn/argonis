package store

import (
	"context"
	"slices"
	"strings"

	"github.com/LightInn/argonis/internal/report"
)

// ActCoverage : des nœuds d'un cluster Kubernetes n'ont pas d'Argonis. Geste d'entretien : il ne
// corrige aucune faille, mais tant qu'il n'est pas fait, les failles des pods de ces nœuds
// n'existent pour personne (kube_coverage.go).
const ActCoverage = "coverage"

// coverageActions ajoute un geste par cluster dont des nœuds n'ont pas d'Argonis, et rend la
// version du kubelet de chaque nœud listé, par cluster (pour le geste de k3s). Le plan d'un
// dossier ou d'une étiquette n'a que ceux des clusters où tournent leurs cibles.
func (s *Store) coverageActions(ctx context.Context, sn *snapshot, acc map[string]*actAcc) (map[string]map[string]string, error) {
	us, err := s.UncoveredNodes(ctx, WholeFleet)
	if err != nil {
		return nil, err
	}
	for i := range us {
		u := &us[i]
		if !sn.scope.Whole() && !slices.ContainsFunc(sn.targets, func(t TargetSummary) bool { return clusterName(&t.Target) == u.Cluster }) {
			continue
		}
		k := ActCoverage + "|" + u.Cluster
		acc[k] = &actAcc{
			a: Action{
				ID: k, Kind: ActCoverage, Project: u.Cluster,
				Deploy: &report.Deploy{Runtime: report.RuntimeKube, Cluster: u.Cluster},
			},
			vulns: map[string]bool{}, targets: map[string]bool{}, via: map[string]int{}, ecos: map[string]bool{},
			pkgs: map[string]bool{}, managers: map[string]bool{}, cover: u,
		}
	}
	return s.clusterVersions(ctx)
}

// coverageSteps : installer Argonis en secondaire sur chaque nœud qui n'en a pas.
func coverageSteps(a *Action, x *actAcc) ([]string, string) {
	u := x.cover
	if u == nil {
		return nil, ""
	}
	if len(u.Missing) == 1 {
		a.Title = "Installer Argonis sur " + u.Missing[0] + ", nœud du cluster " + u.Cluster
	} else {
		a.Title = "Installer Argonis sur " + plural(len(u.Missing), "nœud") + " du cluster " + u.Cluster
	}
	return []string{
		u.Summary(),
		"Installé sur un nœud, Argonis ne lit que les pods de ce nœud : sans lui, " + strings.Join(u.Missing, ", ") + " " + pluralVerb(len(u.Missing)) + " un angle mort, " + podsOf(len(u.Missing)) + " et leurs failles ne sont comptés nulle part.",
		"Pour chacun : Réglages, Machines, « Ajouter une machine », puis coller sur le nœud la commande donnée (son jeton ne sert qu'une fois). Argonis y reconnaît k3s seul et rattache le nœud au cluster " + u.Cluster + ".",
		"Ou, si vous préférez une seule installation pour tout le cluster, le chart Helm (docs/kubernetes.md) : il lit les pods de tous les nœuds.",
	}, JoinHint
}

// podsOf : « ses pods » d'un nœud, « leurs pods » de plusieurs.
func podsOf(n int) string {
	if n > 1 {
		return "leurs pods"
	}
	return "ses pods"
}

func pluralVerb(n int) string {
	if n > 1 {
		return "restent"
	}
	return "reste"
}
