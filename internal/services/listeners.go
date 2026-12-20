package services

import (
	"bufio"
	"cmp"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/LightInn/argonis/internal/report"
)

// Écoute complète de la machine : quels paquets portent un processus qui écoute sur le
// réseau, et peut-on dire qu'il n'y en a pas d'autre ? La pertinence (relevance.Input.
// ServicesKnown) ne présume un démon hors d'atteinte que lorsque la réponse est sûre.
//
// « Connu » veut dire : toutes les sockets en écoute (TCP en LISTEN, UDP liées) du /proc lu
// ont un propriétaire ; chaque propriétaire qui exécute un programme de l'hôte a un
// exécutable lisible, rattaché à un paquet de la distribution (listes de fichiers de dpkg) ou
// établi hors de tout paquet (/usr/local, /opt…). Un programme de l'hôte se reconnaît à son
// espace de montage, ou, pour un service que systemd isole dans le sien (PrivateTmp,
// ProtectSystem), à son exécutable qui est le même fichier que celui de l'hôte. Les autres
// (conteneur en réseau hôte) ont leurs paquets dans l'image. Une socket tenue seulement par
// systemd ou inetd (activation par socket) ne dit pas quel service répondra : l'écoute reste
// alors inconnue, comme pour une socket du noyau sans processus, des descripteurs ou un
// espace de montage illisibles, ou une machine sans dpkg.

// Origines d'un propriétaire de socket.
const (
	ownerUnknown = iota // on ne sait pas d'où vient son programme
	ownerHost           // programme de l'hôte
	ownerOther          // programme d'un conteneur
)

// Owner est un processus qui tient une socket en écoute.
type Owner struct {
	Exe  string // exécutable, chemin dans l'hôte ("" : illisible)
	Kind int    // ownerHost, ownerOther ou ownerUnknown
}

// Listener est une socket en écoute et les processus qui la tiennent.
type Listener struct {
	Addr   string // « 0.0.0.0:22 », « udp/[::]:53 »
	Owners []Owner
}

// superServers : programmes qui tiennent les sockets d'autres services (activation par socket).
var superServers = map[string]bool{"systemd": true, "inetd": true, "xinetd": true, "systemd-socket-proxyd": true}

// ReadListeners lit, sous root (« / »), toutes les sockets en écoute de son /proc et leurs
// propriétaires. ok est faux quand /proc/net ou la liste des processus sont illisibles. Le
// coût est celui d'un parcours des descripteurs de tous les processus : une fois par
// inventaire.
func ReadListeners(root string) (ls []Listener, ok bool) {
	procDir := filepath.Join(root, "proc")
	socks, readable := readSockets(procDir)
	entries, err := os.ReadDir(procDir)
	if !readable || err != nil {
		return nil, false
	}
	hostNS := readLink(filepath.Join(procDir, "1", "ns", "mnt"))
	ls, byInode := indexSockets(socks)
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		dir := filepath.Join(procDir, e.Name())
		var o *Owner
		eachSocket(filepath.Join(dir, "fd"), func(inode string) {
			i, found := byInode[inode]
			if !found {
				return
			}
			if o == nil {
				o = &Owner{}
				*o = ownerOf(root, dir, hostNS)
			}
			if !slices.Contains(ls[i].Owners, *o) {
				ls[i].Owners = append(ls[i].Owners, *o)
			}
		})
	}
	return ls, true
}

// indexSockets : les sockets rangées par adresse, et leur place par inode.
func indexSockets(socks map[string]string) ([]Listener, map[string]int) {
	inodes := make([]string, 0, len(socks))
	for inode := range socks {
		inodes = append(inodes, inode)
	}
	slices.SortFunc(inodes, func(a, b string) int { return cmp.Or(strings.Compare(socks[a], socks[b]), strings.Compare(a, b)) })
	ls := make([]Listener, len(inodes))
	byInode := make(map[string]int, len(inodes))
	for i, inode := range inodes {
		byInode[inode] = i
		ls[i].Addr = socks[inode]
	}
	return ls, byInode
}

// ownerOf : l'exécutable d'un processus et d'où il vient.
func ownerOf(root, dir, hostNS string) Owner {
	exe, deleted := strings.CutSuffix(readLink(filepath.Join(dir, "exe")), " (deleted)")
	if exe == "" || hostNS == "" {
		return Owner{Exe: exe}
	}
	switch ns := readLink(filepath.Join(dir, "ns", "mnt")); {
	case ns == "":
		return Owner{Exe: exe}
	case ns == hostNS:
		return Owner{Exe: exe, Kind: ownerHost}
	case deleted:
		return Owner{Exe: exe} // remplacé depuis : on ne peut plus le comparer à celui de l'hôte
	}
	running, err1 := os.Stat(filepath.Join(dir, "exe"))
	onHost, err2 := os.Stat(filepath.Join(root, exe))
	switch {
	case err1 != nil:
		return Owner{Exe: exe}
	case err2 == nil && os.SameFile(running, onHost):
		return Owner{Exe: exe, Kind: ownerHost} // service isolé par systemd
	}
	return Owner{Exe: exe, Kind: ownerOther}
}

// readSockets : sockets TCP en écoute et UDP liées (inode → adresse).
func readSockets(procDir string) (map[string]string, bool) {
	out, readable := readListen(procDir)
	for _, f := range []string{"udp", "udp6"} {
		b, err := os.ReadFile(filepath.Join(procDir, "net", f))
		if err != nil || !strings.Contains(string(b), "local_address") {
			continue
		}
		parseUDP(string(b), out)
	}
	return out, readable
}

// parseUDP ajoute les sockets UDP liées à un port et sans pair (état 07).
func parseUDP(body string, out map[string]string) {
	sc := bufio.NewScanner(strings.NewReader(body))
	sc.Scan() // en-tête
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) < 10 || fl[3] != "07" || fl[9] == "0" || !strings.HasSuffix(fl[2], ":0000") {
			continue
		}
		host, port, ok := decodeAddr(fl[1])
		if !ok || port == 0 {
			continue
		}
		out[fl[9]] = "udp/" + joinHostPort(host, port)
	}
}

func joinHostPort(host string, port uint64) string {
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return host + ":" + strconv.FormatUint(port, 10)
}

// eachSocket appelle fn pour chaque inode de socket des descripteurs de fdDir.
func eachSocket(fdDir string, fn func(inode string)) {
	fds, err := os.ReadDir(fdDir)
	if err != nil {
		return
	}
	for _, fd := range fds {
		l := readLink(filepath.Join(fdDir, fd.Name()))
		if inode, ok := strings.CutPrefix(l, "socket:["); ok {
			fn(strings.TrimSuffix(inode, "]"))
		}
	}
}

// ListenSources rattache les sockets en écoute aux paquets sources de l'inventaire. complete
// est vrai seulement quand toutes les sockets de l'hôte sont expliquées (voir plus haut) ;
// sources liste alors, sans doublon, les paquets sources qui écoutent. dpkgInfo est le
// répertoire des listes de fichiers de dpkg (« /var/lib/dpkg/info » sous la racine lue).
func ListenSources(ls []Listener, dpkgInfo string, pkgs []report.Package) (sources []string, complete bool) {
	exes := map[string]bool{}
	for _, l := range ls {
		if !hostExes(l, exes) {
			return nil, false
		}
	}
	if len(exes) == 0 {
		return nil, true
	}
	owners, err := dpkgOwners(dpkgInfo, exes)
	if err != nil {
		return nil, false
	}
	source := map[string]string{} // paquet binaire → paquet source
	for _, p := range pkgs {
		source[binaryName(p)] = p.Name
	}
	for exe := range exes {
		bin, packaged := owners[exe]
		if !packaged {
			continue // hors paquet : aucune faille de la distribution n'y est attachée
		}
		src, known := source[bin]
		if !known {
			return nil, false // paquet absent de l'inventaire : on ne sait pas qui il est
		}
		if !slices.Contains(sources, src) {
			sources = append(sources, src)
		}
	}
	slices.Sort(sources)
	return sources, true
}

// hostExes ajoute à exes les programmes de l'hôte qui tiennent la socket. ok est faux quand la
// socket n'est pas expliquée : sans propriétaire (noyau), propriétaire d'origine inconnue, ou
// tenue par l'hôte seulement à travers systemd ou inetd.
func hostExes(l Listener, exes map[string]bool) bool {
	n, super, other := 0, false, false
	for _, o := range l.Owners {
		switch {
		case o.Kind == ownerUnknown:
			return false
		case o.Kind == ownerOther:
			other = true
		case superServers[filepath.Base(o.Exe)]:
			super = true
		default:
			exes[o.Exe] = true
			n++
		}
	}
	return n > 0 || (other && !super)
}

// dpkgOwners : pour chaque exécutable, le paquet binaire dont la liste de fichiers le
// contient. Les listes antérieures à la fusion de /usr citent /sbin/sshd pour /usr/sbin/sshd.
func dpkgOwners(dir string, exes map[string]bool) (map[string]string, error) {
	want := map[string]string{} // chemin cherché → exécutable
	for exe := range exes {
		want[exe] = exe
		if rest, ok := strings.CutPrefix(exe, "/usr"); ok && strings.HasPrefix(rest, "/") {
			want[rest] = exe
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, e := range entries {
		name, isList := strings.CutSuffix(e.Name(), ".list")
		if !isList {
			continue
		}
		bin, _, _ := strings.Cut(name, ":") // « libc6:amd64 »
		if err := scanList(filepath.Join(dir, e.Name()), want, bin, out); err != nil {
			return nil, err
		}
		if len(out) == len(exes) {
			break
		}
	}
	return out, nil
}

func scanList(path string, want map[string]string, bin string, out map[string]string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if exe, ok := want[sc.Text()]; ok {
			out[exe] = bin
		}
	}
	return sc.Err()
}
