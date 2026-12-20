package main

// Connecteurs : tout ce qui relie Argonis à un environnement (moteur de conteneurs,
// Coolify, hôte Incus). La configuration décide lesquels sont actifs ; le reste du code
// ne manipule que les interfaces du paquet collector.

import (
	"errors"
	"fmt"
	"log/slog"
	"os"

	"github.com/LightInn/argonis/internal/collector"
	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/coolify"
	"github.com/LightInn/argonis/internal/docker"
	"github.com/LightInn/argonis/internal/incus"
	"github.com/LightInn/argonis/internal/kube"
)

func newInventorier(cfg config.Config) (collector.Inventorier, func(), error) {
	iv := collector.Inventorier{HostRoot: cfg.HostRoot, TmpDir: cfg.TmpDir}
	cleanup := func() {}
	useTmpDir(cfg.TmpDir)
	iv.OwnImages = splitList(cfg.OwnImages)
	if cfg.Kubernetes {
		k, err := kube.InCluster()
		if err != nil {
			return iv, nil, fmt.Errorf("kubernetes: %w", err)
		}
		k.IgnoreNamespaces, k.Cluster = splitList(cfg.KubeIgnoreNS), cfg.ClusterName
		iv.Runtime, iv.SkipHost = k, true
		return iv, cleanup, nil
	}
	var parts []collector.Runtime
	k3s, ok, err := localK3s(cfg)
	if err != nil {
		return iv, nil, err
	}
	// Sur un nœud k3s sans Docker, ne pas ajouter un moteur qui échouerait à chaque tour (et
	// retiendrait la liste des pods avec lui).
	if cfg.Docker && (!ok || dockerPresent()) {
		d, err := docker.New()
		if err != nil {
			return iv, nil, fmt.Errorf("docker: %w", err)
		}
		parts = append(parts, d)
		cleanup = func() { _ = d.Close() }
	}
	if ok {
		parts = append(parts, k3s)
	}
	switch len(parts) {
	case 0:
	case 1:
		iv.Runtime = parts[0]
	default:
		iv.Runtime = &collector.Runtimes{Parts: parts}
	}
	return iv, cleanup, nil
}

// localK3s ouvre le nœud Kubernetes (k3s, RKE2, k0s, MicroK8s, kubeadm) de cette machine : ARGONIS_K3S=auto le prend s'il est
// détecté et joignable, true l'exige, false l'ignore. Chaque nœud ne rapporte que ses pods.
func localK3s(cfg config.Config) (*kube.Client, bool, error) {
	if cfg.K3s == "false" {
		return nil, false, nil
	}
	d, found := kube.DetectLocal(cfg.HostRoot)
	if !found {
		if cfg.K3s == "true" {
			return nil, false, errors.New("ARGONIS_K3S=true : aucun nœud Kubernetes (k3s, RKE2, k0s, MicroK8s, kubeadm) sur cette machine")
		}
		return nil, false, nil
	}
	k, err := kube.OpenLocal(cfg.HostRoot, d)
	if err != nil {
		if cfg.K3s == "true" {
			return nil, false, err
		}
		slog.Warn("nœud Kubernetes détecté mais illisible : pods ignorés", "distribution", d.Name, "erreur", err)
		return nil, false, nil
	}
	k.IgnoreNamespaces, k.Cluster = splitList(cfg.KubeIgnoreNS), cfg.ClusterName
	// En auto, un Argonis qui lit déjà tout le cluster depuis un pod garde la main (pas de double compte).
	k.YieldToCluster = cfg.K3s == "auto"
	slog.Info("nœud Kubernetes local", "distribution", d.Name, "nœud", k.NodeName, "export containerd", k.Local != nil)
	if k.KubeletIdentity {
		slog.Warn("nœud agent : le cluster est lu avec l'identité du kubelet, qui ne permet de lire ni les Ingress ni les charges de travail : "+
			"pas d'exposition par Ingress, ni de projet ou de gestionnaire (Flux, Argo CD, Helm) posés seulement sur le Deployment", "nœud", k.NodeName)
	}
	return k, true, nil
}

// dockerPresent : un démon Docker est annoncé (DOCKER_HOST) ou son socket est là.
func dockerPresent() bool {
	if os.Getenv("DOCKER_HOST") != "" {
		return true
	}
	_, err := os.Stat("/var/run/docker.sock")
	return err == nil
}

// coolifyClient renvoie le client Coolify, ou nil quand il n'est pas configuré.
func coolifyClient(cfg config.Config) collector.CoolifyAPI {
	if cfg.CoolifyURL == "" {
		return nil
	}
	return coolify.NewClient(cfg.CoolifyURL, cfg.CoolifyToken)
}

// machineSources renvoie les sources de machines supplémentaires (hôte Incus).
func machineSources(cfg config.Config, nodes collector.NodeLister) []collector.MachineSource {
	if !cfg.Incus || cfg.Kubernetes {
		return nil
	}
	ic, err := incus.New(cfg.IncusSocket, cfg.IncusProject)
	if err != nil {
		slog.Warn("Incus ignoré", "erreur", err)
		return nil
	}
	return []collector.MachineSource{&collector.IncusSource{API: ic, Nodes: nodes}}
}
