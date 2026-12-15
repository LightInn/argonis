package collector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/incus"
	"github.com/LightInn/argonis/internal/ingest"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/kube"
	"github.com/LightInn/argonis/internal/store"
)

// IncusAPI est la partie du client Incus utilisée ici.
type IncusAPI interface {
	Instances(ctx context.Context) ([]incus.Instance, error)
	ReadFile(ctx context.Context, instance, path string) ([]byte, error)
}

// IncusSource inventorie les instances d'un hôte Incus. Chaque instance devient une
// machine à part entière (« hôte.instance ») : ses paquets système, et, si elle porte un
// cluster k3s, les images exécutées par ses pods.
type IncusSource struct {
	API IncusAPI
	// Remplaçable dans les tests : ouvre le client Kubernetes d'une instance k3s.
	Kube func(in incus.Instance, kc incus.Kubeconfig) (DockerAPI, error)
	// ScanTree inventorie un système de fichiers reconstitué (défaut : inventory.ScanHost).
	ScanTree func(ctx context.Context, root string) ([]inventory.Package, error)
}

// Fichiers qui décrivent les paquets d'un système, lus dans chaque instance.
var packageDBs = []string{
	"/etc/os-release", "/usr/lib/os-release",
	"/var/lib/dpkg/status",
	"/lib/apk/db/installed",
	"/var/lib/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite",
}

const k3sKubeconfig = "/etc/rancher/k3s/k3s.yaml"

// NodeFor nomme la machine d'une instance.
func NodeFor(host, instance string) string {
	return config.SanitizeNodeName(host + "." + instance)
}

// Inventory enregistre chaque instance démarrée. Les échecs d'une instance sont des
// avertissements : les autres continuent.
func (s *IncusSource) Inventory(ctx context.Context, c *Collector) []string {
	var warnings []string
	warn := func(f string, a ...any) {
		w := fmt.Sprintf(f, a...)
		slog.Warn(w)
		warnings = append(warnings, w)
	}
	instances, err := s.API.Instances(ctx)
	if err != nil {
		return []string{"Incus : " + err.Error()}
	}
	host := c.NodeName()
	for _, in := range instances {
		if ctx.Err() != nil {
			return warnings
		}
		if !in.Running() {
			continue
		}
		node := NodeFor(host, in.Name)
		if !ingest.ValidNodeName(node) {
			warn("Incus : nom d'instance %q inutilisable", in.Name)
			continue
		}
		iv := Inventorier{TmpDir: c.TmpDir, HostName: in.Name, OwnImages: c.OwnImages,
			ScanHost: func(ctx context.Context, _ string) ([]inventory.Package, error) {
				return s.scanInstance(ctx, in)
			}, ScanImage: c.ScanImage}
		var k8s string
		if kc, err := s.kubeconfig(ctx, in); err == nil {
			open := s.Kube
			if open == nil {
				open = openK3s
			}
			if api, err := open(in, kc); err == nil {
				iv.Docker, k8s = api, " + k3s"
			} else {
				warn("Incus %s : k3s injoignable : %v", in.Name, err)
			}
		}
		slog.Info("inventaire d'instance Incus", "instance", in.Name, "type", in.Type, "k3s", k8s != "")
		r, err := iv.Build(ctx, func(ctx context.Context, ids []string) ([]string, error) {
			return ingest.MissingImages(ctx, c.Store, node, ids)
		})
		if err != nil {
			warn("Incus %s : %v", in.Name, err)
			continue
		}
		r.Node, r.Version, r.IntervalS = node, c.Version, int64(c.Interval/time.Second)
		for _, w := range r.Warnings {
			warn("Incus %s : %s", in.Name, w)
		}
		r.Warnings = nil
		if err := ingest.Apply(ctx, c.Store, node, store.RolePrimary, r); err != nil {
			warn("Incus %s : %v", in.Name, err)
		}
	}
	return warnings
}

// scanInstance recopie les bases de paquets de l'instance dans un dossier temporaire,
// puis l'inventorie comme un hôte.
func (s *IncusSource) scanInstance(ctx context.Context, in incus.Instance) ([]inventory.Package, error) {
	root, err := os.MkdirTemp("", "argonis-incus-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(root)
	found := 0
	for _, p := range packageDBs {
		b, err := s.API.ReadFile(ctx, in.Name, p)
		if errors.Is(err, incus.ErrNotFound) {
			continue
		}
		if err != nil {
			if found == 0 && p == packageDBs[0] {
				return nil, fmt.Errorf("lecture de %s (agent Incus démarré dans la VM ?) : %w", p, err)
			}
			continue
		}
		dst := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(p, "/")))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(dst, b, 0o600); err != nil {
			return nil, err
		}
		found++
	}
	if found == 0 {
		return nil, fmt.Errorf("aucune base de paquets lisible")
	}
	scan := s.ScanTree
	if scan == nil {
		scan = inventory.ScanHost
	}
	return scan(ctx, root)
}

// kubeconfig lit celui de k3s dans l'instance (absent : pas de cluster).
func (s *IncusSource) kubeconfig(ctx context.Context, in incus.Instance) (incus.Kubeconfig, error) {
	b, err := s.API.ReadFile(ctx, in.Name, k3sKubeconfig)
	if err != nil {
		return incus.Kubeconfig{}, err
	}
	return incus.ParseKubeconfig(b)
}

func openK3s(in incus.Instance, kc incus.Kubeconfig) (DockerAPI, error) {
	if len(in.Addresses) == 0 {
		return nil, fmt.Errorf("pas d'adresse IP")
	}
	cl, err := kube.WithClientCert("https://"+net.JoinHostPort(in.Addresses[0], "6443"), kc.CA, kc.Cert, kc.Key, kc.Token, "127.0.0.1")
	if err != nil {
		return nil, err
	}
	switch in.Architecture {
	case "aarch64", "arm64":
		cl.Arch = "arm64"
	default:
		cl.Arch = "amd64"
	}
	return cl, nil
}
