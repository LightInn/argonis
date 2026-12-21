package collector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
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
	// Ignore : invités laissés de côté, par numéro ou par nom (pare-feu, routeur, Windows…).
	Ignore []string
}

// maxPackageDB plafonne la lecture d'une base de paquets dans un conteneur : son root décide
// de sa taille, et c'est le collecteur root du nœud qui la lit. Une vraie base rpm fait
// quelques dizaines de Mio.
const maxPackageDB = 256 << 20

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
	var warnings, vms []string
	for _, g := range guests {
		if !g.Running() || s.ignored(g) {
			continue
		}
		if g.Kind == proxmox.KindVM {
			if !liveSecondary(ctx, s.Nodes, config.SanitizeNodeName(guestName(g)), now) {
				vms = append(vms, fmt.Sprintf("%d « %s »", g.VMID, guestName(g)))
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
		iv.HostDeploy = &report.Deploy{Runtime: report.RuntimeProxmox, Manager: report.ManagerProxmox, Instance: strconv.Itoa(g.VMID), InstanceType: report.InstanceContainer}
		iv.ScanHost = func(ctx context.Context, _ string) ([]inventory.Package, error) { return s.scanLXC(ctx, g) }
		iv.GuestRoot = func() string { return s.initRoot(g) }
		slog.Info("conteneur Proxmox", "vmid", g.VMID, "nom", g.Name)
		machines = append(machines, Machine{Name: node, Inventorier: iv})
	}
	if len(vms) > 0 {
		warnings = append(warnings, vmHint(vms))
	}
	return machines, warnings, nil
}

// ignored : l'invité est dans la liste d'exclusion (numéro ou nom).
func (s *ProxmoxSource) ignored(g proxmox.Guest) bool {
	id := strconv.Itoa(g.VMID)
	for _, x := range s.Ignore {
		if x == id || (g.Name != "" && x == g.Name) {
			return true
		}
	}
	return false
}

// vmHint : une VM démarrée ne s'inventorie que de l'intérieur. Un seul avertissement pour
// toutes celles dont aucun secondaire du même nom n'envoie.
func vmHint(vms []string) string {
	what := "la VM " + vms[0] + " ne se lit"
	if len(vms) > 1 {
		what = "les VM " + strings.Join(vms, ", ") + " ne se lisent"
	}
	return "Proxmox : " + what + " pas depuis le nœud : installez-y un secondaire Argonis (argonis secondary join …), ou excluez-les (réglage connectors.proxmox_ignore)"
}

func guestName(g proxmox.Guest) string {
	if g.Name != "" {
		return g.Name
	}
	return "ct" + strconv.Itoa(g.VMID)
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

// resolveIn suit, dans le conteneur, les liens du dernier élément d'un chemin absolu, et rend le
// chemin relatif à root à ouvrir. os.Root suit seul un lien relatif, mais refuse une cible
// absolue (/etc/os-release → /usr/lib/os-release) comme sortant de la racine : dans le
// conteneur, elle part pourtant de sa propre racine. « .. » s'arrête à cette racine ; os.Root
// garde la main sur les dossiers intermédiaires.
func resolveIn(root *os.Root, name string) (string, error) {
	p := path.Clean("/" + name)
	for range maxLinks {
		rel := strings.TrimPrefix(p, "/")
		if fi, err := root.Lstat(rel); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
			return rel, nil //nolint:nilerr // l'ouverture qui suit rend l'erreur, avec son chemin
		}
		target, err := root.Readlink(rel)
		if err != nil {
			return "", err
		}
		if path.IsAbs(target) {
			p = path.Clean(target)
		} else {
			p = path.Join(path.Dir(p), target)
		}
	}
	return "", fmt.Errorf("%s : plus de %d liens symboliques à suivre", name, maxLinks)
}

// maxLinks : liens symboliques suivis au plus pour un fichier d'un invité.
const maxLinks = 8

// initRoot : la racine du conteneur telle que son init la voit, avec son propre /proc, où se
// lisent ses services et ses ports ("" : init inconnu ; le point de montage de LXC n'a pas de
// /proc vivant).
func (s *ProxmoxSource) initRoot(g proxmox.Guest) string {
	if g.PID <= 0 {
		return ""
	}
	p := filepath.Join(s.Root, "proc", strconv.Itoa(g.PID), "root")
	if _, err := os.Stat(p); err != nil {
		return ""
	}
	return p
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
		b, err := readCapped(rootfs, p, maxPackageDB)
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
	if err := osReleaseFallback(tmp); err != nil {
		return nil, err
	}
	scan := s.ScanTree
	if scan == nil {
		scan = inventory.ScanHost
	}
	return scan(ctx, tmp)
}

// readCapped lit un fichier ordinaire du conteneur (chemin absolu dans le conteneur), sans
// dépasser max octets. L'ouverture ne bloque pas : une FIFO posée à la place d'une base de
// paquets ne suspend pas le collecteur.
func readCapped(root *os.Root, name string, maxBytes int64) ([]byte, error) {
	name, err := resolveIn(root, name)
	if err != nil {
		return nil, err
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // lecture seule : rien à perdre
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s : pas un fichier ordinaire", name)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("%s : plus de %d Mio, ignoré", name, maxBytes>>20)
	}
	return b, nil
}
