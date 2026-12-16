package main

// Connecteurs : tout ce qui relie Argonis à un environnement (moteur de conteneurs,
// Coolify, hôte Incus). La configuration décide lesquels sont actifs ; le reste du code
// ne manipule que les interfaces du paquet collector.

import (
	"fmt"
	"log/slog"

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
		k.IgnoreNamespaces = splitList(cfg.KubeIgnoreNS)
		iv.Runtime, iv.SkipHost = k, true
		return iv, cleanup, nil
	}
	if cfg.Docker {
		d, err := docker.New()
		if err != nil {
			return iv, nil, fmt.Errorf("docker: %w", err)
		}
		iv.Runtime = d
		cleanup = func() { _ = d.Close() }
	}
	return iv, cleanup, nil
}

// coolifyClient renvoie le client Coolify, ou nil quand il n'est pas configuré.
func coolifyClient(cfg config.Config) collector.CoolifyAPI {
	if cfg.CoolifyURL == "" {
		return nil
	}
	return coolify.NewClient(cfg.CoolifyURL, cfg.CoolifyToken)
}

// machineSources renvoie les sources de machines supplémentaires (hôte Incus).
func machineSources(cfg config.Config) []collector.MachineSource {
	if !cfg.Incus || cfg.Kubernetes {
		return nil
	}
	ic, err := incus.New(cfg.IncusSocket, cfg.IncusProject)
	if err != nil {
		slog.Warn("Incus ignoré", "erreur", err)
		return nil
	}
	return []collector.MachineSource{&collector.IncusSource{API: ic}}
}
