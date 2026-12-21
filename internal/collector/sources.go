package collector

import (
	"context"
	"log/slog"
	"slices"

	"github.com/LightInn/argonis/internal/docker"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/kube"
	"github.com/LightInn/argonis/internal/report"
)

// Relevé par source (report.Source) : ce que chaque moteur de conteneurs, chaque source de
// machines et Coolify ont donné à ce passage. Une source qui ne répond pas ne produit aucune
// cible : sans ce relevé, elle passerait pour une source vide, et le plan pour un parc sain.

// partResult : ce qu'un moteur de conteneurs a donné à la dernière liste.
type partResult struct {
	rt  Runtime
	n   int // conteneurs gardés
	err error
}

// runtimeSources : le relevé des moteurs de la machine après leur liste (cs, err). kc : le
// cluster que lit la machine, quand la liste a réussi.
func runtimeSources(rt Runtime, cs []docker.Container, err error, kc *report.KubeCluster) []report.Source {
	parts := []partResult{{rt: rt, n: len(cs), err: err}}
	if m, ok := rt.(*Runtimes); ok {
		m.mu.Lock()
		parts = m.parts
		m.mu.Unlock()
	}
	out := make([]report.Source, 0, len(parts))
	for _, p := range parts {
		s := sourceOf(p.rt)
		if p.err != nil {
			s.Error = p.err.Error()
		} else {
			s.Items = p.n
		}
		if s.Kind == report.SourceKube && kc != nil && kc.Cluster == s.Name {
			s.Nodes = len(kc.Nodes)
		}
		out = append(out, s)
	}
	return out
}

// clusterNamed : un moteur qui lit les pods d'un cluster Kubernetes.
type clusterNamed interface{ ClusterName() string }

// sourceOf : le genre et le nom d'un moteur de conteneurs.
func sourceOf(rt Runtime) report.Source {
	cn, ok := rt.(clusterNamed)
	if !ok {
		return report.Source{Kind: report.SourceDocker}
	}
	s := report.Source{Kind: report.SourceKube, Name: cn.ClusterName()}
	if k, ok := rt.(*kube.Client); ok {
		s.Node, s.Kubeconfig = k.NodeName, k.Kubeconfig
	}
	return s
}

// runtimeOff : parmi les sources coupées par la configuration, les moteurs de conteneurs
// (relevés avec l'inventaire de la machine).
func runtimeOff(off []report.Source) []report.Source {
	var out []report.Source
	for _, s := range off {
		if slices.Contains(report.RuntimeSourceKinds, s.Kind) {
			out = append(out, s)
		}
	}
	return out
}

// offOf : les sources coupées par la configuration du genre kind.
func offOf(off []report.Source, kind string) []report.Source {
	var out []report.Source
	for _, s := range off {
		if s.Kind == kind {
			out = append(out, s)
		}
	}
	return out
}

// machineSourceKind : le genre d'une source de machines.
func machineSourceKind(src MachineSource) string {
	switch src.(type) {
	case *IncusSource:
		return report.SourceIncus
	case *ProxmoxSource:
		return report.SourceProxmox
	}
	return report.SourceMachines
}

// MachineSourceKinds : les sources relevées par le collecteur du principal, hors inventaire
// d'une machine.
var MachineSourceKinds = []string{report.SourceIncus, report.SourceProxmox, report.SourceMachines}

// saveSources enregistre le relevé de sources du principal lui-même (Coolify, sources de
// machines). final : à la fin du passage (sinon au fil de l'eau, sans compter un passage de plus).
func (c *Collector) saveSources(ctx context.Context, kinds []string, ss []report.Source, final bool) {
	if err := c.Store.ReplaceScanSources(context.WithoutCancel(ctx), c.NodeName(), kinds, ss, final); err != nil {
		slog.Warn("relevé des sources", "erreur", err)
	}
}

// watchHostScan : vrai, après l'inventaire, si les paquets de la machine n'ont pas pu être lus
// (machine virtuelle sans agent).
func watchHostScan(iv *Inventorier) *bool {
	failed := new(bool)
	if scan := iv.ScanHost; scan != nil {
		iv.ScanHost = func(ctx context.Context, root string) ([]inventory.Package, error) {
			pkgs, err := scan(ctx, root)
			*failed = *failed || err != nil
			return pkgs, err
		}
	}
	return failed
}
