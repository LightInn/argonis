package collector

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/ingest"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/proxmox"
	"github.com/LightInn/argonis/internal/report"
)

// ProxmoxAPI est la partie du client Proxmox utilisée ici.
type ProxmoxAPI interface {
	Guests(ctx context.Context) ([]proxmox.Guest, error)
}

// ProxmoxSource fournit les conteneurs LXC d'un nœud Proxmox VE comme machines
// (MachineSource). Chaque conteneur démarré devient « hôte.conteneur » : ses paquets système,
// lus dans son système de fichiers depuis le nœud. Une VM ne se lit pas de l'extérieur : un
// avertissement dit d'y installer un secondaire, tant qu'aucun secondaire de ce nom n'envoie.
type ProxmoxSource struct {
	API ProxmoxAPI
	// Root : la racine du nœud (ARGONIS_HOST_ROOT), sous laquelle se lisent les conteneurs.
	Root string
	// Nodes : les machines connues du principal (secondaires installés dans les VM).
	Nodes NodeLister
	// Now : horloge, remplaçable dans les tests.
	Now func() time.Time
	// ScanTree inventorie un système de fichiers reconstitué (défaut : inventory.ScanHost).
	ScanTree func(ctx context.Context, root string) ([]inventory.Package, error)
}

// GuestNode nomme la machine d'un invité : « hôte.nom », ou « hôte.ct101 » sans nom.
func GuestNode(host string, g proxmox.Guest) string {
	name := g.Name
	if name == "" {
		name = "ct" + strconv.Itoa(g.VMID)
	}
	return config.SanitizeNodeName(host + "." + name)
}

// Machines liste les conteneurs démarrés, et signale les VM à équiper d'un secondaire.
func (s *ProxmoxSource) Machines(ctx context.Context, host string, base Inventorier) ([]Machine, []string, error) {
	guests, err := s.API.Guests(ctx)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	var machines []Machine
	var warnings []string
	for _, g := range guests {
		if !g.Running() {
			continue
		}
		if g.Kind == proxmox.KindVM {
			if w := s.vmHint(ctx, g, now); w != "" {
				warnings = append(warnings, w)
			}
			continue
		}
		node := GuestNode(host, g)
		if !ingest.ValidNodeName(node) {
			warnings = append(warnings, fmt.Sprintf("Proxmox : nom de conteneur %q inutilisable", g.Name))
			continue
		}
		iv := base
		iv.HostName, iv.SkipHost, iv.Runtime = guestName(g), false, nil // le Docker du nœud n'est pas celui du conteneur
		iv.HostDeploy = &report.Deploy{Runtime: report.RuntimeProxmox, Manager: report.ManagerProxmox, Instance: strconv.Itoa(g.VMID)}
		iv.ScanHost = func(ctx context.Context, _ string) ([]inventory.Package, error) { return s.scanLXC(ctx, g) }
		slog.Info("conteneur Proxmox", "vmid", g.VMID, "nom", g.Name)
		machines = append(machines, Machine{Name: node, Inventorier: iv})
	}
	return machines, warnings, nil
}

func guestName(g proxmox.Guest) string {
	if g.Name != "" {
		return g.Name
	}
	return "ct" + strconv.Itoa(g.VMID)
}

// vmHint : une VM démarrée ne s'inventorie que de l'intérieur. Rien à dire si un secondaire
// portant son nom envoie déjà.
func (s *ProxmoxSource) vmHint(ctx context.Context, g proxmox.Guest, now time.Time) string {
	name := config.SanitizeNodeName(guestName(g))
	if liveSecondary(ctx, s.Nodes, name, now) {
		return ""
	}
	return fmt.Sprintf("Proxmox : la VM %d « %s » ne se lit pas depuis le nœud : installez-y un secondaire Argonis (argonis secondary join …) pour l'inventorier", g.VMID, guestName(g))
}

// lxcRoot : le système de fichiers d'un conteneur démarré, vu du nœud : la racine de son
// processus init, sinon le point de montage de LXC.
func (s *ProxmoxSource) lxcRoot(g proxmox.Guest) string {
	if g.PID > 0 {
		p := filepath.Join(s.Root, "proc", strconv.Itoa(g.PID), "root")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return filepath.Join(s.Root, "var/lib/lxc", strconv.Itoa(g.VMID), "rootfs")
}

// scanLXC recopie les bases de paquets du conteneur dans un dossier temporaire, puis les
// inventorie comme un hôte. Les fichiers sont lus confinés à la racine du conteneur : un
// lien symbolique qui en sort (vers les fichiers du nœud) est refusé.
func (s *ProxmoxSource) scanLXC(ctx context.Context, g proxmox.Guest) ([]inventory.Package, error) {
	rootfs, err := os.OpenRoot(s.lxcRoot(g))
	if err != nil {
		return nil, fmt.Errorf("système de fichiers du conteneur %d : %w", g.VMID, err)
	}
	defer func() { _ = rootfs.Close() }() // lecture seule : rien à perdre
	tmp, err := os.MkdirTemp("", "argonis-pve-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmp) }() // dossier temporaire : best effort
	found := 0
	for _, p := range packageDBs {
		b, err := rootfs.ReadFile(strings.TrimPrefix(p, "/"))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			slog.Warn("fichier du conteneur illisible", "vmid", g.VMID, "fichier", p, "err", err)
			continue
		}
		dst := filepath.Join(tmp, filepath.FromSlash(strings.TrimPrefix(p, "/")))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(dst, b, 0o600); err != nil {
			return nil, err
		}
		found++
	}
	if found == 0 {
		return nil, errors.New("aucune base de paquets lisible")
	}
	scan := s.ScanTree
	if scan == nil {
		scan = inventory.ScanHost
	}
	return scan(ctx, tmp)
}
