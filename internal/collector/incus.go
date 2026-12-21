package collector

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"

	"github.com/LightInn/argonis/internal/bump"
	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/incus"
	"github.com/LightInn/argonis/internal/ingest"
	"github.com/LightInn/argonis/internal/intrusion"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/kube"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/shell"
)

// IncusAPI est la partie du client Incus utilisée ici.
type IncusAPI interface {
	Instances(ctx context.Context) ([]incus.Instance, error)
	ReadFile(ctx context.Context, in incus.Instance, path string) ([]byte, error)
}

// IncusSource fournit les instances d'un hôte Incus comme machines (MachineSource). Chaque
// instance démarrée devient « hôte.instance » : ses paquets système, et, si elle porte un
// cluster k3s, les images exécutées par ses pods.
type IncusSource struct {
	API IncusAPI
	// Remplaçable dans les tests : ouvre le client Kubernetes d'une instance k3s.
	Kube func(in incus.Instance, kc incus.Kubeconfig) (Runtime, error)
	// Nodes : les machines connues du principal, pour savoir si le secondaire d'une instance
	// envoie bien (nil : un secondaire installé n'est jamais tenu pour vivant).
	Nodes NodeLister
	// Now : horloge, remplaçable dans les tests.
	Now func() time.Time
	// ScanTree inventorie un système de fichiers reconstitué (défaut : inventory.ScanHost).
	ScanTree func(ctx context.Context, root string) ([]inventory.Package, error)
	// Storage : dossier des pools de stockage d'Incus vu du collecteur (défaut
	// incus.StoragePools) ; sert à lire le journal des conteneurs.
	Storage string
	// Spool : dossier de l'hôte où copier le journal d'une machine virtuelle le temps de le lire.
	Spool string
	// Root : racine de l'hôte vue du collecteur (ARGONIS_HOST_ROOT, "" : /), d'où se lit le
	// /proc de l'init d'un conteneur.
	Root string
}

// Fichiers qui décrivent les paquets d'un système, lus dans chaque instance.
var packageDBs = []string{
	"/etc/os-release", "/usr/lib/os-release",
	"/var/lib/dpkg/status",
	"/lib/apk/db/installed",
	"/var/lib/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite",
}

const k3sKubeconfig = "/etc/rancher/k3s/k3s.yaml"

// NodeFor nomme la machine d'une instance : « hôte.instance », ou « hôte.projet.instance »
// hors du projet Incus par défaut (deux projets peuvent avoir une instance du même nom).
func NodeFor(host string, in incus.Instance) string {
	if in.Project != "" && in.Project != incus.DefaultProject {
		return config.SanitizeNodeName(host + "." + in.Project + "." + in.Name)
	}
	return config.SanitizeNodeName(host + "." + in.Name)
}

// Machines liste les instances démarrées. Une instance dont le k3s est injoignable reste
// inventoriée (système seul) avec un avertissement.
func (s *IncusSource) Machines(ctx context.Context, host string, base Inventorier) ([]Machine, []string, error) {
	instances, err := s.API.Instances(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("Incus : %w", err)
	}
	var machines []Machine
	var warnings []string
	for _, in := range instances {
		if !in.Running() {
			continue
		}
		node := NodeFor(host, in)
		if !ingest.ValidNodeName(node) {
			warnings = append(warnings, fmt.Sprintf("Incus : nom d'instance %q inutilisable", in.Name))
			continue
		}

		iv, warn := s.inventorier(ctx, base, in)
		if warn != "" {
			warnings = append(warnings, warn)
		}
		slog.Info("instance Incus", "instance", in.Name, "type", in.Type, "k3s", iv.Runtime != nil)
		machines = append(machines, Machine{Name: node, Inventorier: iv})
	}
	return machines, warnings, nil
}

// inventorier prépare l'inventaire d'une instance : ses paquets, lus par l'agent Incus, et
// son k3s s'il en a un (injoignable : système seul, avec un avertissement).
func (s *IncusSource) inventorier(ctx context.Context, base Inventorier, in incus.Instance) (iv Inventorier, warn string) {
	iv = base
	iv.HostName, iv.SkipHost = in.Name, false
	iv.HostDeploy = &report.Deploy{Runtime: report.RuntimeIncusHost, Manager: report.ManagerIncus, Instance: in.Name, IncusProject: in.Project, InstanceType: in.Type}
	iv.Runtime = nil // le Docker de l'hôte n'est pas celui de l'instance
	iv.ScanHost = func(ctx context.Context, _ string) ([]inventory.Package, error) {
		return s.scanInstance(ctx, in)
	}
	iv.Guest = func() string { return s.initProc(in) }
	kc, err := s.kubeconfig(ctx, in)
	if err != nil {
		return iv, "" // pas de k3s
	}
	leave, note := s.leavePods(ctx, in)
	if leave {
		// Le secondaire de l'instance rapporte déjà les pods de son nœud : les lire ici aussi
		// les compterait deux fois (sous « hôte.instance » et sous le nom du secondaire).
		slog.Info("instance Incus : pods laissés au secondaire Argonis installé dedans", "instance", in.Name)
		return iv, ""
	}
	open := s.Kube
	if open == nil {
		open = openK3s
	}
	rt, err := open(in, kc)
	if err != nil {
		return iv, strings.TrimPrefix(note+" ; ", " ; ") + fmt.Sprintf("Incus %s : k3s injoignable : %v", in.Name, err)
	}
	if cl, ok := rt.(*kube.Client); ok {
		cl.Registries = s.registries(ctx, in)
		iv.HostDeploy.Cluster = cl.ClusterName() // l'instance est un nœud de ce cluster
	}
	iv.Runtime = rt
	return iv, note
}

// initProc : le /proc, vu de l'hôte, du processus init d'un conteneur démarré
// (« /proc/4242 »), où se lisent ses processus, son espace réseau et sa racine (root). Vide
// pour une machine virtuelle, ou quand ce processus n'est pas prouvé être celui de l'instance
// (son cgroup doit nommer lxc.payload.<instance>) : PID réutilisé, collecteur dans un autre
// espace de PID que l'hôte. Rien n'est alors lu, plutôt que la machine d'un autre.
func (s *IncusSource) initProc(in incus.Instance) string {
	if in.Type != incus.TypeContainer || strings.ContainsAny(in.Name+in.Project, "/\n") {
		return ""
	}
	lxc := in.Name
	if in.Project != "" && in.Project != incus.DefaultProject {
		lxc = in.Project + "_" + in.Name
	}
	return provenInit(s.Root, in.PID, []string{"lxc.payload." + lxc})
}

// scanInstance recopie les bases de paquets de l'instance dans un dossier temporaire,
// puis l'inventorie comme un hôte.
func (s *IncusSource) scanInstance(ctx context.Context, in incus.Instance) ([]inventory.Package, error) {
	root, err := os.MkdirTemp("", "argonis-incus-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(root) }() // dossier temporaire : best effort
	found, err := s.copyDBs(ctx, in, root)
	if err != nil {
		return nil, err
	}
	if found == 0 {
		return nil, errors.New("aucune base de paquets lisible")
	}
	if err := osReleaseFallback(root); err != nil {
		return nil, err
	}
	scan := s.ScanTree
	if scan == nil {
		scan = inventory.ScanHost
	}
	return scan(ctx, root)
}

// osReleaseFallback : sans /etc/os-release lisible, SCALIBR ne lit pas /usr/lib/os-release et ne
// reconnaît plus la distribution (paquets rangés sous « Linux », aucune faille). Celui de
// /usr/lib, quand il a été recopié, prend alors sa place, comme le prévoit os-release(5).
func osReleaseFallback(root string) error {
	etc := filepath.Join(root, "etc", "os-release")
	if _, err := os.Stat(etc); err == nil {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(root, "usr", "lib", "os-release"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil // aucun des deux : rien à faire
	}
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(etc), 0o700); err != nil {
		return err
	}
	return os.WriteFile(etc, b, 0o600)
}

// copyDBs recopie sous root les bases de paquets que l'instance a, et rend leur nombre.
// La première illisible (et non absente) dit que l'agent ne répond pas.
func (s *IncusSource) copyDBs(ctx context.Context, in incus.Instance, root string) (int, error) {
	found := 0
	for _, p := range packageDBs {
		b, err := s.API.ReadFile(ctx, in, p)
		if errors.Is(err, incus.ErrNotFound) {
			continue
		}
		if err != nil {
			if found == 0 && p == packageDBs[0] {
				return 0, fmt.Errorf("lecture de %s (agent Incus démarré dans la VM ?) : %w", p, err)
			}
			continue
		}
		dst := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(p, "/")))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return 0, err
		}
		if err := os.WriteFile(dst, b, 0o600); err != nil {
			return 0, err
		}
		found++
	}
	return found, nil
}

// leavePods dit si les pods de l'instance sont à laisser à son propre secondaire : il y est
// installé (/etc/argonis/secondary.env), lit les pods (pas ARGONIS_K3S=false), et le principal
// l'a vu récemment. Installé mais silencieux (arrêté, désappairé, version trop ancienne pour
// envoyer) : les pods sont lus ici, et note le dit pour le rapport.
func (s *IncusSource) leavePods(ctx context.Context, in incus.Instance) (leave bool, note string) {
	env, err := s.API.ReadFile(ctx, in, "/etc/argonis/secondary.env")
	if err != nil {
		return false, ""
	}
	common, _ := s.API.ReadFile(ctx, in, "/etc/argonis/argonis.env") // facultatif
	if envValue("ARGONIS_K3S", common, env) == "false" {
		return false, ""
	}
	host, err := s.API.ReadFile(ctx, in, "/etc/hostname")
	if err != nil {
		host = []byte(in.Name) // Incus nomme l'instance comme son hôte
	}
	name := secondaryName(envValue("ARGONIS_NODE_NAME", common, env), string(host))
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	if liveSecondary(ctx, s.Nodes, name, now) {
		return true, ""
	}
	return false, fmt.Sprintf("Incus %s : un secondaire Argonis y est installé (machine « %s ») mais n'a rien envoyé récemment : ses pods sont lus par le principal en attendant", in.Name, name)
}

// kubeconfig lit celui de k3s dans l'instance (absent : pas de cluster).
func (s *IncusSource) kubeconfig(ctx context.Context, in incus.Instance) (incus.Kubeconfig, error) {
	b, err := s.API.ReadFile(ctx, in, k3sKubeconfig)
	if err != nil {
		return incus.Kubeconfig{}, err
	}
	return incus.ParseKubeconfig(b)
}

// registries lit, dans l'instance, les identifiants de registre de k3s et RKE2 : les nœuds
// tirent leurs images avec eux, sans imagePullSecrets. Absents : trousseau vide.
func (s *IncusSource) registries(ctx context.Context, in incus.Instance) authn.Keychain {
	var kcs []authn.Keychain
	for _, p := range bump.RegistriesFiles {
		if b, err := s.API.ReadFile(ctx, in, p); err == nil {
			kcs = append(kcs, bump.ParseRegistries(b))
		}
	}
	return authn.NewMultiKeychain(kcs...)
}

func openK3s(in incus.Instance, kc incus.Kubeconfig) (Runtime, error) {
	if len(in.Addresses) == 0 {
		return nil, errors.New("pas d'adresse IP")
	}
	cl, err := kube.WithClientCert("https://"+net.JoinHostPort(in.Addresses[0], "6443"), kc.CA, kc.Cert, kc.Key, kc.Token, "127.0.0.1")
	if err != nil {
		return nil, err
	}
	cl.Kubeconfig = k3sKubeconfig // lu dans l'instance : c'est là qu'on le vérifie
	switch in.Architecture {
	case "aarch64", "arm64":
		cl.Arch = "arm64"
	default:
		cl.Arch = "amd64"
	}
	return cl, nil
}

// incusExec : le début de commande qui lance un remède dans l'instance, depuis l'hôte.
// Un nom que le shell interpréterait (Incus n'en accepte pas) devient un gabarit, jamais une valeur
// entre apostrophes : la commande se colle aussi dans fish, qui ne les lit pas comme sh.
func incusExec(in incus.Instance) intrusion.On {
	word := func(s, ph string) string {
		if shell.Plain(s) {
			return s
		}
		return ph
	}
	on := "incus exec"
	if in.Project != "" && in.Project != incus.DefaultProject {
		on += " --project " + word(in.Project, "<projet exact>")
	}
	return intrusion.On(on + " " + word(in.Name, "<instance exacte>"))
}

// IntrusionTargets rend les instances démarrées, lisibles par l'API de fichiers d'Incus, pour
// les contrôles d'intrusion. Une instance arrêtée n'est pas contrôlée.
func (s *IncusSource) IntrusionTargets(ctx context.Context, host string) ([]IntrusionTarget, []string, error) {
	files, ok := s.API.(IncusFiles)
	if !ok {
		return nil, nil, errors.New("Incus : lecture de fichiers indisponible pour les contrôles d'intrusion")
	}
	instances, err := s.API.Instances(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("Incus : %w", err)
	}
	var out []IntrusionTarget
	var warns []string
	for _, in := range instances {
		node := NodeFor(host, in)
		if !ingest.ValidNodeName(node) {
			warns = append(warns, fmt.Sprintf("Incus : nom d'instance %q inutilisable", in.Name))
			continue
		}
		// Une instance arrêtée reste une cible : son passage est enregistré « impossible », jamais
		// laissé sur un ancien « rien à signaler ».
		ir := IncusReader{API: files, In: in, Storage: s.Storage, Spool: s.Spool, Proc: s.initProc(in)}
		if ir.Proc != "" {
			// Un conteneur se lit depuis l'hôte, sous sa racine, comme pour l'inventaire.
			ir.Root = &intrusion.RootReader{Dir: filepath.Join(ir.Proc, "root")}
		}
		var rd intrusion.Reader = ir
		if !in.Running() {
			rd = stoppedReader{}
		}
		out = append(out, IntrusionTarget{Node: node, Reader: rd, On: incusExec(in)})
	}
	return out, warns, nil
}
