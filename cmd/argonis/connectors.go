package main

// Connecteurs : tout ce qui relie Argonis à un environnement (moteur de conteneurs,
// Coolify, hôte Incus). La configuration décide lesquels sont actifs ; le reste du code
// ne manipule que les interfaces du paquet collector.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/LightInn/argonis/internal/collector"
	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/coolify"
	"github.com/LightInn/argonis/internal/docker"
	"github.com/LightInn/argonis/internal/incus"
	"github.com/LightInn/argonis/internal/kube"
	"github.com/LightInn/argonis/internal/proxmox"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/setup"
)

func newInventorier(cfg config.Config) (collector.Inventorier, func(), error) {
	iv := collector.Inventorier{HostRoot: cfg.HostRoot, TmpDir: cfg.TmpDir}
	useTmpDir(cfg.TmpDir)
	iv.OwnImages = splitList(cfg.OwnImages)
	if cfg.Kubernetes {
		k, err := kube.InCluster()
		if err != nil {
			return iv, nil, fmt.Errorf("kubernetes: %w", err)
		}
		k.IgnoreNamespaces, k.Cluster = splitList(cfg.KubeIgnoreNS), cfg.ClusterName
		iv.Runtime, iv.SkipHost = k, true
		return iv, func() {}, nil
	}
	e := &engines{cfg: cfg}
	if err := e.build(); err != nil { // au démarrage, une configuration impossible arrête tout
		return iv, nil, err
	}
	iv.Engines = e.get
	return iv, e.close, nil
}

// engines : les moteurs de conteneurs de la machine (Docker, nœud Kubernetes), relus avant
// chaque inventaire (collector.Inventorier.Engines). En « auto », Docker ou k3s installés après
// Argonis sont lus dès l'analyse suivante ; les sources présentes que la configuration coupe
// sont relevées (report.Source.Off) pour que le plan le dise.
type engines struct {
	cfg config.Config

	mu     sync.Mutex
	key    string // présence relevée à la dernière construction (presenceKey)
	rt     collector.Runtime
	deploy *report.Deploy
	closer func()
	off    []report.Source
	offAt  time.Time // relevé des sources coupées, gardé une minute (lu deux fois par analyse)
}

// get : les moteurs à jour, reconstruits si la présence de Docker ou du nœud a changé.
func (e *engines) get(ctx context.Context) collector.Engines {
	e.mu.Lock()
	defer e.mu.Unlock()
	if presenceKey(e.cfg) != e.key {
		if err := e.build(); err != nil {
			slog.Warn("moteurs de conteneurs : configuration impossible, moteurs précédents gardés", "erreur", err)
		}
	}
	if time.Since(e.offAt) > time.Minute {
		e.off, e.offAt = dormantSources(ctx, e.cfg), time.Now()
	}
	return collector.Engines{Runtime: e.rt, HostDeploy: e.deploy, Off: e.off}
}

// build ouvre les moteurs présents (appelé sous e.mu, ou avant tout usage).
func (e *engines) build() error {
	key, rebuilt := presenceKey(e.cfg), e.key != ""
	var parts []collector.Runtime
	k3s, ok, err := localK3s(e.cfg)
	if err != nil {
		e.key = key // pas d'avertissement à chaque analyse
		return err
	}
	closer := func() {}
	// Sur un nœud k3s sans Docker, ne pas ajouter un moteur qui échouerait à chaque tour (et
	// retiendrait la liste des pods avec lui).
	present := config.DockerPresent()
	if config.Enabled(e.cfg.Docker, present) && (!ok || present) {
		d, err := docker.New()
		if err != nil {
			e.key = key
			return fmt.Errorf("docker: %w", err)
		}
		parts = append(parts, d)
		closer = func() { _ = d.Close() }
	}
	e.close()
	e.key, e.closer, e.rt, e.deploy, e.offAt = key, closer, nil, nil, time.Time{}
	if ok {
		parts = append(parts, k3s)
		// La machine est un nœud de ce cluster : ses paquets et son k3s se rangent avec lui
		// (dossiers « cluster: », geste de k3s par cluster).
		e.deploy = &report.Deploy{Cluster: k3s.ClusterName()}
	}
	switch len(parts) {
	case 0:
	case 1:
		e.rt = parts[0]
	default:
		e.rt = &collector.Runtimes{Parts: parts}
	}
	if rebuilt {
		slog.Info("moteurs de conteneurs relus : la machine a changé", "docker", present && config.Enabled(e.cfg.Docker, present), "nœud Kubernetes", ok)
	}
	return nil
}

func (e *engines) close() {
	if e.closer != nil {
		e.closer()
	}
}

// presenceKey : ce qui, sur la machine, décide des sources lues : Docker, nœud Kubernetes,
// Incus présents ou non, et leur mode. Un changement relance la construction des moteurs.
func presenceKey(cfg config.Config) string {
	_, k3s := kube.DetectLocal(cfg.HostRoot)
	return fmt.Sprintf("docker=%s:%t k3s=%s:%t incus=%s:%t", cfg.Docker, config.DockerPresent(), cfg.K3s, k3s, cfg.Incus, cfg.IncusPresent())
}

// dormantSources : les sources présentes sur la machine que la configuration coupe. Docker est
// compté (sa liste se lit sans rien analyser) ; Coolify se reconnaît à son conteneur, et ne
// compte que s'il n'est pas relié (le collecteur en décide).
func dormantSources(ctx context.Context, cfg config.Config) []report.Source {
	out := dormantDocker(ctx, cfg)
	if cfg.K3s == config.ModeOff {
		if d, found := kube.DetectLocal(cfg.HostRoot); found {
			out = append(out, report.Source{Kind: report.SourceKube, Off: true, Node: kube.NodeName(cfg.HostRoot, d)})
		}
	}
	if cfg.Incus == config.ModeOff && cfg.IncusPresent() {
		out = append(out, report.Source{Kind: report.SourceIncus, Off: true})
	}
	return out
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
	k.YieldToCluster, k.ClusterNamespace = cfg.K3s == "auto", cfg.ClusterNS
	slog.Info("nœud Kubernetes local", "distribution", d.Name, "nœud", k.NodeName, "export containerd", k.Local != nil)
	if k.KubeletIdentity {
		slog.Warn("nœud agent : le cluster est lu avec l'identité du kubelet, qui ne permet de lire ni les Ingress ni les charges de travail : "+
			"pas d'exposition par Ingress, ni de projet ou de gestionnaire (Flux, Argo CD, Helm) posés seulement sur le Deployment", "nœud", k.NodeName)
	}
	return k, true, nil
}

// dormantDocker : Docker coupé alors qu'il est là (compté), et Coolify qui tourne dedans.
func dormantDocker(ctx context.Context, cfg config.Config) []report.Source {
	if !config.DockerPresent() {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var cs []docker.Container
	listed := false
	if d, err := docker.New(); err == nil {
		cs, err = d.Containers(ctx)
		listed = err == nil
		_ = d.Close()
	}
	var out []report.Source
	if cfg.Docker == config.ModeOff {
		s := report.Source{Kind: report.SourceDocker, Off: true}
		if listed {
			s.Items = len(cs)
		}
		out = append(out, s)
	}
	if setup.CoolifyURL(cs) != "" {
		out = append(out, report.Source{Kind: report.SourceCoolify, Off: true})
	}
	return out
}

// coolifyDeployer renvoie le client de redéploiement Coolify (son propre jeton, permission
// « deploy »), ou nil et pourquoi quand il est désactivé.
func coolifyDeployer(cfg config.Config) (collector.CoolifyDeployAPI, string) {
	switch {
	case !cfg.CoolifyDeploy:
		return nil, "le redéploiement est désactivé (Réglages, Connecteurs, « Redéployer dans Coolify depuis Argonis »)"
	case cfg.CoolifyURL == "":
		return nil, "Coolify n'est pas relié (Réglages, Connecteurs)"
	case cfg.CoolifyDeployToken == "":
		return nil, "aucun jeton de redéploiement Coolify (Réglages, Connecteurs) : créez-en un avec la permission « deploy »"
	}
	return coolify.NewClient(cfg.CoolifyURL, cfg.CoolifyDeployToken), ""
}

// coolifyClient renvoie le client Coolify, ou nil quand il n'est pas configuré.
func coolifyClient(cfg config.Config) collector.CoolifyAPI {
	if cfg.CoolifyURL == "" {
		return nil
	}
	return coolify.NewClient(cfg.CoolifyURL, cfg.CoolifyToken)
}

// machineSources renvoie les sources de machines supplémentaires (hôte Incus, nœud Proxmox).
func machineSources(cfg config.Config, nodes collector.NodeLister) []collector.MachineSource {
	if cfg.Kubernetes {
		return nil
	}
	var out []collector.MachineSource
	if config.Enabled(cfg.Incus, cfg.IncusPresent()) {
		if ic, err := incus.New(cfg.IncusSocket, cfg.IncusProject); err != nil {
			slog.Warn("Incus ignoré", "erreur", err)
		} else {
			out = append(out, &collector.IncusSource{API: ic, Nodes: nodes, Storage: filepath.Join(cfg.HostRoot, incus.StoragePools), Spool: filepath.Dir(cfg.DBPath), Root: cfg.HostRoot})
		}
	}
	if src := proxmoxSource(cfg, nodes); src != nil {
		out = append(out, src)
	}
	return out
}

// proxmoxSource ouvre le nœud Proxmox VE local : ARGONIS_PROXMOX=auto le prend quand
// /etc/pve est là et qu'un jeton est donné, true l'exige (sinon un avertissement), false l'ignore.
func proxmoxSource(cfg config.Config, nodes collector.NodeLister) collector.MachineSource {
	if cfg.Proxmox == "false" {
		return nil
	}
	if _, err := os.Stat(filepath.Join(cfg.HostRoot, proxmox.ConfigDir)); err != nil {
		if cfg.Proxmox == "true" {
			slog.Warn("ARGONIS_PROXMOX=true : ce n'est pas un nœud Proxmox VE (" + proxmox.ConfigDir + " absent)")
		}
		return nil
	}
	if cfg.ProxmoxToken == "" {
		slog.Info("nœud Proxmox VE : donnez un jeton d'API en lecture seule (réglage connectors.proxmox_token ou ARGONIS_PROXMOX_TOKEN) pour inventorier ses conteneurs LXC")
		return nil
	}
	pc, err := proxmox.Open(cfg.HostRoot, cfg.ProxmoxURL, cfg.ProxmoxToken)
	if err != nil {
		slog.Warn("Proxmox ignoré", "erreur", err)
		return nil
	}
	return &collector.ProxmoxSource{API: pc, Root: cfg.HostRoot, Nodes: nodes, Ignore: splitList(cfg.ProxmoxIgnore)}
}
