package intrusion

import (
	"context"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/LightInn/argonis/internal/services"
)

// Le programme qui écoute sur un port, nommé à côté du port : le collecteur tourne en root et
// lit, comme pour l'écoute de l'hôte (services.ReadListenersOf), les sockets de /proc/net puis
// les descripteurs de chaque processus. Rien n'est exécuté. Le programme n'entre pas dans
// l'empreinte du port : le lire est une course (un service qui redémarre au moment du passage
// n'a plus de processus), un conteneur change de nom à chaque déploiement, et un programme
// remplacé sous le même nom ne se verrait pas davantage. Il dit seulement quoi regarder ; ce
// qui le livre (fichiers des paquets, unités systemd) est suivi par les autres contrôles.

// PortOwnerReader : un lecteur qui sait dire quels processus tiennent les sockets en écoute de
// la machine (son /proc, lu depuis l'hôte) et quel paquet livre leurs exécutables. Une machine
// virtuelle n'en a pas : ses ports gardent la commande ss qui les montre.
type PortOwnerReader interface {
	PortProcesses(ctx context.Context) (map[string][]services.PortProcess, bool)
	// ExePackages : le paquet de chaque exécutable ; known est faux sans base dpkg lisible.
	ExePackages(ctx context.Context, exes map[string]bool) (pkgs map[string]string, known bool)
}

// PortProcesses : les processus qui tiennent les sockets en écoute de la machine.
func (l LocalReader) PortProcesses(context.Context) (map[string][]services.PortProcess, bool) {
	root := l.Root
	if root == "" {
		root = "/"
	}
	return services.ReadPortProcessesOf(filepath.Join(root, "proc"), "", root)
}

// ExePackages : le paquet dpkg de chaque exécutable.
func (l LocalReader) ExePackages(_ context.Context, exes map[string]bool) (map[string]string, bool) {
	root := l.Root
	if root == "" {
		root = "/"
	}
	pkgs, err := services.DpkgOwners(root, exes)
	return pkgs, err == nil
}

// Mots qui ouvrent les parties d'un programme (programText), relus par parseProgram.
const (
	progUnit      = "unité "
	progUserUnit  = "service utilisateur de " // suivi de « <compte> : <unité> » ou « l'UID <n> : <unité> »
	progOfUID     = "l'UID "
	progPackage   = "paquet "
	progContainer = "conteneur "
	progPod       = "pod "
	progExe       = "exécutable "
	progNoPackage = "exécutable hors paquet : "
	progSocket    = "activation par socket"
	progSep       = ", "  // entre les parties d'un processus
	progOr        = " ; " // entre deux processus différents
	maxProgram    = 300
)

// namePrograms nomme le programme de chaque port observé, quand le lecteur sait lire les
// processus de la machine.
func namePrograms(ctx context.Context, e *Env, obs []Observation) {
	pr, ok := e.r.(PortOwnerReader)
	if !ok || len(obs) == 0 {
		return
	}
	procs, ok := pr.PortProcesses(ctx)
	if !ok {
		return
	}
	n := programNamer{e: e}
	exes := map[string]bool{}
	for _, o := range obs {
		for _, p := range procs[sockAddr(o.Key)] {
			if p.Host && p.Exe != "" {
				exes[p.Exe] = true
			}
		}
	}
	if len(exes) > 0 {
		n.pkgs, n.pkgsKnown = pr.ExePackages(ctx, exes)
	}
	for i := range obs {
		obs[i].Program = n.text(ctx, obs[i].Key, procs[sockAddr(obs[i].Key)])
	}
}

// sockAddr : l'adresse d'une socket telle que services la note (« 0.0.0.0:22 »,
// « udp/[::]:53 »), depuis la clé d'un port (« tcp:0.0.0.0:22 », « udp:[::]:53 »).
func sockAddr(key string) string {
	proto, addr, _ := strings.Cut(key, ":")
	if proto == protoUDP {
		return "udp/" + addr
	}
	return addr
}

// sysd : le nom du processus systemd et de son paquet.
const sysd = "systemd"

// systemExes : les programmes qui tiennent les ports d'autres services (activation par socket,
// docker-proxy), où le système les installe et quels paquets les livrent. Le nom court d'un
// processus se choisit (comm, argv[0]) : il ne vaut que si l'exécutable réel est à sa place et
// livré par l'un de ces paquets (sa liste de fichiers dpkg). Sinon le processus est décrit comme
// un autre : son exécutable, hors paquet.
var systemExes = map[string]struct{ paths, pkgs []string }{
	sysd:                    {[]string{"/usr/lib/systemd/systemd", "/lib/systemd/systemd"}, []string{sysd}},
	"systemd-socket-proxyd": {[]string{"/usr/lib/systemd/systemd-socket-proxyd", "/lib/systemd/systemd-socket-proxyd"}, []string{sysd}},
	"inetd":                 {[]string{"/usr/sbin/inetd"}, []string{"openbsd-inetd", "inetutils-inetd"}},
	"xinetd":                {[]string{"/usr/sbin/xinetd"}, []string{"xinetd"}},
	"docker-proxy": {
		[]string{"/usr/bin/docker-proxy", "/usr/sbin/docker-proxy", "/usr/libexec/docker/docker-proxy"},
		[]string{"docker-ce", "docker.io", "moby-engine"},
	},
}

// programNamer garde ce qui se lit une fois par passage : paquets des exécutables, conteneurs
// Docker publiés, pods.
type programNamer struct {
	e         *Env
	pkgs      map[string]string
	pkgsKnown bool
	pub       map[string]container // ports publiés par Docker, lus au premier besoin
	pods      map[string]string    // uid → « espace/nom », lus au premier besoin
	accounts  map[string]string    // UID → compte, lus au premier besoin (unités utilisateur)
}

// system : p est bien le programme du système qui porte ce nom (voir systemExes).
func (n *programNamer) system(p services.PortProcess, names ...string) bool {
	if !p.Host || !slices.Contains(names, p.Name) {
		return false
	}
	s := systemExes[p.Name]
	return slices.Contains(s.paths, p.Exe) && slices.Contains(s.pkgs, n.pkgs[p.Exe])
}

// text : le programme qui tient la socket du port key, en clair ; "" s'il ne se lit pas.
func (n *programNamer) text(ctx context.Context, key string, procs []services.PortProcess) string {
	var parts []string
	for _, p := range procs {
		if s := n.process(ctx, key, p); s != "" && !slices.Contains(parts, s) {
			parts = append(parts, s)
		}
	}
	s := strings.Join(parts, progOr)
	if len(s) > maxProgram {
		s = strings.ToValidUTF8(s[:maxProgram], "") + "…"
	}
	return s
}

// process : un processus et ce qui le rattache (unité, paquet, conteneur, pod).
func (n *programNamer) process(ctx context.Context, key string, p services.PortProcess) string {
	name := cleanName(p.Name)
	if name == "" {
		return ""
	}
	seg := []string{name}
	switch {
	case n.system(p, sysd, "inetd", "xinetd", "systemd-socket-proxyd"):
		seg = append(seg, progSocket)
	case n.system(p, "docker-proxy") && n.isPublished(ctx, key):
		// docker-proxy n'est cru que livré par Docker et pour un port qu'un conteneur publie.
		c, _ := n.published(ctx, key)
		seg = append(seg, progContainer+cleanName(c.name)+" (image "+cleanName(c.image)+")")
	case p.Host:
		switch {
		case p.Unit != "" && p.UserUID != "":
			seg = append(seg, progUserUnit+n.account(ctx, p.UserUID)+" : "+cleanName(p.Unit))
		case p.Unit != "":
			seg = append(seg, progUnit+cleanName(p.Unit))
		}
		switch pkg := n.pkgs[p.Exe]; {
		case pkg != "":
			seg = append(seg, progPackage+cleanName(pkg))
		case p.Exe != "" && n.pkgsKnown:
			seg = append(seg, progNoPackage+cleanName(p.Exe))
		case p.Exe != "":
			seg = append(seg, progExe+cleanName(p.Exe))
		}
	case p.Container != "":
		seg = append(seg, n.container(ctx, p))
	}
	return strings.Join(seg, progSep)
}

// account : le compte d'un UID (« alice »), ou « l'UID 1000 » s'il ne se lit pas.
func (n *programNamer) account(ctx context.Context, uid string) string {
	if n.accounts == nil {
		n.accounts = map[string]string{}
		accs, _ := readAccounts(ctx, n.e)
		for _, a := range accs {
			n.accounts[strconv.Itoa(a.uid)] = a.name
		}
	}
	if a, ok := n.accounts[uid]; ok {
		return cleanName(a)
	}
	return progOfUID + cleanName(uid)
}

// isPublished : un conteneur Docker en marche publie le port de key.
func (n *programNamer) isPublished(ctx context.Context, key string) bool {
	_, ok := n.published(ctx, key)
	return ok
}

// published : le conteneur Docker qui publie le port de key.
func (n *programNamer) published(ctx context.Context, key string) (container, bool) {
	if n.pub == nil {
		n.pub = dockerPublished(ctx, n.e)
	}
	proto, addr, _ := strings.Cut(key, ":")
	c, ok := n.pub[proto+":"+addr[strings.LastIndex(addr, ":")+1:]]
	return c, ok
}

// container : le conteneur d'un processus qui n'est pas de la machine. Docker garde son nom et
// son image ; un pod se nomme par le dossier de ses journaux que tient le kubelet
// (/var/log/pods/<espace>_<nom>_<uid>) ; à défaut, le début de son identifiant.
func (n *programNamer) container(ctx context.Context, p services.PortProcess) string {
	if c, _ := readContainer(ctx, n.e, dockerContainers+"/"+p.Container+"/"); c.name != "" {
		return progContainer + cleanName(c.name) + " (image " + cleanName(c.image) + ")"
	}
	if p.PodUID != "" {
		if n.pods == nil {
			n.pods = readPods(ctx, n.e)
		}
		if pod, ok := n.pods[p.PodUID]; ok {
			return progPod + cleanName(pod)
		}
	}
	return progContainer + p.Container[:12]
}

// podLogs : les dossiers de journaux des pods que tient le kubelet.
const podLogs = "/var/log/pods"

// readPods : uid → « espace/nom » des pods de la machine.
func readPods(ctx context.Context, e *Env) map[string]string {
	out := map[string]string{}
	names, err := e.List(ctx, podLogs)
	if err != nil {
		return out
	}
	for _, d := range names {
		parts := strings.Split(d, "_")
		if len(parts) == 3 {
			out[parts[2]] = parts[0] + "/" + parts[1]
		}
	}
	return out
}

// cleanName : un nom lu sur la machine (choisi parfois par qui lance le processus), sans ce qui
// se confondrait avec la forme d'un programme (virgule, point-virgule) ni caractère de contrôle.
func cleanName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == ',' || r == ';' || !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, strings.TrimSpace(s))
	if utf8.RuneCountInString(s) > 80 {
		s = string([]rune(s)[:80]) + "…"
	}
	return s
}

// program : un programme relu depuis son texte (le premier processus).
type program struct {
	name, unit, container, pod string
	// userUnit : unité utilisateur, de account ("" : compte inconnu).
	userUnit, account string
	socket            bool
}

// parseProgram relit le texte d'un programme (programText) ; vide, rien.
func parseProgram(s string) program {
	first, _, _ := strings.Cut(s, progOr)
	seg := strings.Split(first, progSep)
	p := program{name: seg[0]}
	for _, x := range seg[1:] {
		switch {
		case strings.HasPrefix(x, progUserUnit):
			p.account, p.userUnit, _ = strings.Cut(strings.TrimPrefix(x, progUserUnit), " : ")
			if strings.HasPrefix(p.account, progOfUID) {
				p.account = ""
			}
		case strings.HasPrefix(x, progUnit):
			p.unit = strings.TrimPrefix(x, progUnit)
		case strings.HasPrefix(x, progContainer):
			p.container, _, _ = strings.Cut(strings.TrimPrefix(x, progContainer), " ")
		case strings.HasPrefix(x, progPod):
			p.pod = strings.TrimPrefix(x, progPod)
		case x == progSocket:
			p.socket = true
		}
	}
	return p
}
