package services

import (
	"bufio"
	"cmp"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/rootfs"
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
	Unit string // fichier d'unité systemd du processus (« /usr/lib/systemd/system/tomcat10.service »), "" : aucun
}

// interpreters : exécutables qui font tourner le programme d'un autre paquet (Tomcat sur java,
// RabbitMQ sur beam.smp, un démon Python sur python3.13). La socket n'est alors pas au paquet
// de l'exécutable : on la rattache au paquet de l'unité systemd qui a lancé le processus, et
// sans unité empaquetée, l'écoute reste inconnue.
var interpreters = regexp.MustCompile(`^(java|jsvc|beam(\.smp)?|erl(exec)?|python[0-9.]*|pypy[0-9.]*|perl[0-9.]*|ruby[0-9.]*|node(js)?|bun|deno|php[0-9.]*|php-cgi[0-9.]*|lua(jit|[0-9.]*)|tclsh[0-9.]*|guile[0-9.]*|dotnet|mono(-sgen)?|R|Rscript|julia|sbcl|bash|dash|sh|zsh|ksh[0-9]*|mksh|busybox)$`)

// Interpreter : l'exécutable est un interpréteur ou un environnement d'exécution.
func Interpreter(exe string) bool { return interpreters.MatchString(filepath.Base(exe)) }

// Listener est une socket en écoute et les processus qui la tiennent.
type Listener struct {
	Addr   string // « 0.0.0.0:22 », « udp/[::]:53 »
	Owners []Owner
	Libs   []string // objets partagés chargés par les programmes de l'hôte qui la tiennent (mod_php dans apache2)
}

// superServers : programmes qui tiennent les sockets d'autres services (activation par socket).
var superServers = map[string]bool{"systemd": true, "inetd": true, "xinetd": true, "systemd-socket-proxyd": true}

// ReadListeners lit, sous root (« / »), toutes les sockets en écoute de son /proc et leurs
// propriétaires. ok est faux quand /proc/net ou la liste des processus sont illisibles. Le
// coût est celui d'un parcours des descripteurs de tous les processus : une fois par
// inventaire.
func ReadListeners(root string) (ls []Listener, ok bool) {
	return ReadListenersOf(filepath.Join(root, "proc"), "", root)
}

// ReadListenersOf : comme ReadListeners, pour la machine dont init est le processus de
// référence dans procDir, le /proc de l'hôte (voir ReadProcOf) ; ses fichiers sont sous root,
// lus par rootfs.
func ReadListenersOf(procDir, init, root string) (ls []Listener, ok bool) {
	socks, readable := readSockets(netBase(procDir, init))
	entries, err := os.ReadDir(procDir)
	if !readable || err != nil {
		return nil, false
	}
	host := readHostIDs(procDir, init)
	rt, err := rootfs.Open(root)
	if err != nil {
		return nil, false
	}
	defer func() { _ = rt.Close() }()
	ls, byInode := indexSockets(socks)
	libs := make([]map[string]bool, len(ls))
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err == nil {
			readOwner(rt, filepath.Join(procDir, e.Name()), host, ls, byInode, libs)
		}
	}
	for i, set := range libs {
		ls[i].Libs = slices.Sorted(maps.Keys(set))
	}
	return ls, true
}

// readOwner ajoute le processus dir aux sockets en écoute qu'il tient, et les objets
// partagés qu'il a chargés quand c'est un programme de l'hôte (pas systemd ni inetd).
func readOwner(rt *rootfs.Root, dir string, host hostIDs, ls []Listener, byInode map[string]int, libs []map[string]bool) {
	var o *Owner
	var loaded []string
	eachSocket(filepath.Join(dir, "fd"), func(inode string) {
		i, found := byInode[inode]
		if !found {
			return
		}
		if o == nil {
			o = &Owner{}
			*o = ownerOf(rt, dir, host)
			if o.Kind == ownerHost && !superServers[filepath.Base(o.Exe)] {
				loaded = sharedObjects(dir)
			}
		}
		if !slices.Contains(ls[i].Owners, *o) {
			ls[i].Owners = append(ls[i].Owners, *o)
		}
		if len(loaded) > 0 && libs[i] == nil {
			libs[i] = map[string]bool{}
		}
		for _, so := range loaded {
			libs[i][so] = true
		}
	})
}

// sharedObjects : les objets partagés que le processus a chargés (/proc/<pid>/maps), sans
// doublon. Un module (mod_php dans apache2) répond sur la socket du programme qui le charge.
func sharedObjects(dir string) []string {
	b, err := os.ReadFile(filepath.Join(dir, "maps"))
	if err != nil {
		return nil
	}
	var out []string
	for line := range strings.SplitSeq(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || !strings.HasPrefix(f[5], "/") {
			continue
		}
		p := strings.Join(f[5:], " ")
		if p = strings.TrimSuffix(p, " (deleted)"); !strings.Contains(filepath.Base(p), ".so") {
			continue
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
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

// ownerOf : l'exécutable d'un processus et d'où il vient (procOrigin).
func ownerOf(rt *rootfs.Root, dir string, host hostIDs) Owner {
	exe, _ := strings.CutSuffix(readLink(filepath.Join(dir, "exe")), " (deleted)")
	if exe == "" {
		return Owner{}
	}
	switch procOrigin(rt, dir, host) {
	case originHost:
		return Owner{Exe: exe, Kind: ownerHost, Unit: unitOf(dir)}
	case originOther:
		return Owner{Exe: exe, Kind: ownerOther}
	}
	return Owner{Exe: exe}
}

// unitOf : le fichier d'unité systemd du processus, lu dans son cgroup
// (« 0::/system.slice/tomcat10.service »). Une unité modèle (« getty@tty1.service ») renvoie à
// son modèle ; une unité d'utilisateur (sous « user@1000.service ») à celles des utilisateurs ;
// une session ou un conteneur (« .scope ») à rien.
func unitOf(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, "cgroup"))
	if err != nil {
		return ""
	}
	for line := range strings.SplitSeq(strings.TrimSpace(string(b)), "\n") {
		_, cg, _ := strings.Cut(line, "::")
		if cg == "" {
			continue // cgroup v1 : seule la hiérarchie unifiée (0::) dit l'unité de façon sûre
		}
		parts := strings.Split(cg, "/")
		unit := parts[len(parts)-1]
		if !strings.HasSuffix(unit, ".service") {
			return ""
		}
		if at := strings.IndexByte(unit, '@'); at >= 0 {
			unit = unit[:at+1] + ".service"
		}
		dirUnits := "/usr/lib/systemd/system/"
		if slices.ContainsFunc(parts, func(p string) bool { return strings.HasPrefix(p, "user@") }) {
			dirUnits = "/usr/lib/systemd/user/"
		}
		return dirUnits + unit
	}
	return ""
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
// sources liste alors, sans doublon, les paquets sources qui écoutent. Les listes de fichiers de
// dpkg se lisent sous root (/var/lib/dpkg/info), par rootfs : la racine peut être un invité.
// Les objets partagés chargés par un programme qui écoute ajoutent leur paquet source quand
// module le retient (un paquet à démon comme php8.4 : voir relevance.DaemonSource) ; les
// bibliothèques courantes (libc, openssl) ne sont pas comptées comme des services.
func ListenSources(ls []Listener, root string, pkgs []report.Package, module func(source string) bool) (sources []string, complete bool) {
	exes := map[string]bool{}  // exécutables et fichiers d'unité à rattacher à un paquet
	units := map[string]bool{} // fichiers d'unité qui doivent être empaquetés
	libs := map[string]bool{}  // objets partagés chargés
	for _, l := range ls {
		if !hostExes(l, exes, units) {
			return nil, false
		}
		for _, so := range l.Libs {
			libs[so] = true
		}
	}
	if len(exes) == 0 {
		return nil, true
	}
	want := maps.Clone(exes)
	maps.Copy(want, libs)
	owners, err := dpkgOwners(root, want)
	if err != nil || !packaged(owners, units) {
		return nil, false
	}
	return sourcesOf(want, exes, owners, pkgs, module)
}

// sourcesOf : les paquets sources des fichiers de want qui écoutent, programmes (exes) ou
// modules retenus par module.
func sourcesOf(want, exes map[string]bool, owners map[string]string, pkgs []report.Package, module func(string) bool) ([]string, bool) {
	source := map[string]string{} // paquet binaire → paquet source
	for _, p := range pkgs {
		source[binaryName(p)] = p.Name
	}
	set := map[string]bool{}
	for f := range want {
		bin, inPkg := owners[f]
		if !inPkg {
			continue // hors paquet : aucune faille de la distribution n'y est attachée
		}
		src, known := source[bin]
		switch {
		case !known:
			return nil, false // paquet absent de l'inventaire : on ne sait pas qui il est
		case exes[f] || (module != nil && module(src)):
			set[src] = true
		}
	}
	return slices.Sorted(maps.Keys(set)), true
}

// packaged : chaque fichier d'unité appartient à un paquet. Un interpréteur lancé par une unité
// de l'administrateur (/etc/systemd/system) ne dit pas quel paquet écoute.
func packaged(owners map[string]string, units map[string]bool) bool {
	for u := range units {
		if _, ok := owners[u]; !ok {
			return false
		}
	}
	return true
}

// hostExes ajoute à exes les programmes de l'hôte qui tiennent la socket, et pour un
// interpréteur, le fichier d'unité qui l'a lancé (aussi dans units). Faux quand la socket n'est
// pas expliquée : sans propriétaire (noyau), propriétaire d'origine inconnue, interpréteur hors
// de toute unité, ou tenue par l'hôte seulement à travers systemd ou inetd.
func hostExes(l Listener, exes, units map[string]bool) bool {
	n, super, other := 0, false, false
	for _, o := range l.Owners {
		switch {
		case o.Kind == ownerUnknown:
			return false
		case o.Kind == ownerOther:
			other = true
		case superServers[filepath.Base(o.Exe)]:
			super = true
		case Interpreter(o.Exe) && o.Unit == "":
			return false
		default:
			exes[o.Exe] = true
			if Interpreter(o.Exe) {
				exes[o.Unit], units[o.Unit] = true, true
			}
			n++
		}
	}
	return n > 0 || (other && !super)
}

// dpkgOwners : pour chaque exécutable, le paquet binaire dont la liste de fichiers le
// contient. Les listes antérieures à la fusion de /usr citent /sbin/sshd pour /usr/sbin/sshd.
func dpkgOwners(root string, exes map[string]bool) (map[string]string, error) {
	want := map[string]string{} // chemin cherché → exécutable
	for exe := range exes {
		want[exe] = exe
		if rest, ok := strings.CutPrefix(exe, "/usr"); ok && strings.HasPrefix(rest, "/") {
			want[rest] = exe
		}
	}
	rt, err := rootfs.Open(root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rt.Close() }()
	entries, err := rt.ReadDir(dpkgInfo)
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
		if err := scanList(rt, dpkgInfo+"/"+e.Name(), want, bin, out); err != nil {
			return nil, err
		}
		if len(out) == len(exes) {
			break
		}
	}
	return out, nil
}

// dpkgInfo : les listes de fichiers des paquets installés.
const dpkgInfo = "/var/lib/dpkg/info"

func scanList(rt *rootfs.Root, file string, want map[string]string, bin string, out map[string]string) error {
	f, err := rt.Open(file)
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

// BinaryName : le paquet binaire d'un paquet de l'inventaire (« openssh-server » pour la source
// openssh), lu dans son PURL ; son nom à défaut.
func BinaryName(p report.Package) string { return binaryName(p) }
