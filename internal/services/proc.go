package services

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/LightInn/argonis/internal/rootfs"
)

// Process est un processus d'un service du catalogue, avec les adresses TCP sur lesquelles il
// écoute.
type Process struct {
	PID  int
	Name string // comm (« postgres »)
	Exe  string // chemin de l'exécutable ("" : illisible)
	// Open : où lire l'exécutable (/proc/<pid>/exe : le fichier qui tourne, même remplacé
	// depuis). Il n'est jamais exécuté.
	Open   string
	Listen []string // « 0.0.0.0:5432 », « [::1]:6379 »
	// Args : la ligne de commande, pour trouver les fichiers de configuration et quelques
	// options (--auth, --skip-grant-tables). Elle peut porter un secret (--requirepass x) :
	// elle ne sort jamais du collecteur, rien n'en est copié dans le rapport.
	Args []string
	// Host : le processus est un programme de l'hôte, vérifié (procOrigin) : son espace de
	// montage, ou celui d'un service durci par systemd. Faux quand rien ne tranche (collecteur
	// en conteneur sans CAP_SYS_PTRACE) : il peut alors appartenir à un conteneur.
	Host bool
}

// ReadProc lit, sous procDir (« /proc »), les processus du catalogue et leurs sockets TCP en
// écoute. ok est faux quand les processus ne peuvent pas être lus (/proc absent, comme sous la
// racine d'une instance Incus inventoriée de l'extérieur) : on ne sait alors pas si un service
// tourne. Les processus d'un conteneur (procOrigin) sont laissés de côté : un PostgreSQL en
// conteneur n'est pas celui de l'hôte ; un service durci par systemd, si. Un zombie ne tourne
// plus.
//
// Le coût est d'une lecture de /proc/<pid>/comm par processus, et du parcours des descripteurs
// des seuls processus du catalogue : à faire une fois par inventaire.
func ReadProc(procDir string) (procs []Process, ok bool) {
	return ReadProcOf(procDir, "", filepath.Dir(procDir))
}

// ReadProcOf lit les processus de la machine dont init est le processus de référence, dans
// procDir, le /proc de l'hôte : ceux de son espace de montage, et les sockets de son espace
// réseau (procDir/<init>/net). init vide : l'hôte (PID 1, procDir/net). Les services d'un
// conteneur invité se lisent ainsi depuis l'hôte, sans lire le /proc de l'invité, que son
// root peut recouvrir (faux exe, faux net). root : la racine de ses fichiers, lue par rootfs.
func ReadProcOf(procDir, init, root string) (procs []Process, ok bool) {
	listen, readable := readListen(netBase(procDir, init))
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
	wanted := exeWanted()
	for _, e := range entries {
		if p, ok := readProcess(rt, filepath.Join(procDir, e.Name()), host, wanted, listen); ok {
			procs = append(procs, p)
		}
	}
	slices.SortFunc(procs, func(a, b Process) int { return a.PID - b.PID })
	return procs, true
}

// readListen : les sockets TCP en écoute (inode → adresse) ; readable faux si /proc/net est illisible.
func readListen(procDir string) (listen map[string]string, readable bool) {
	listen = map[string]string{}
	for _, f := range []string{"tcp", "tcp6"} {
		b, err := os.ReadFile(filepath.Join(procDir, "net", f))
		if err != nil || !strings.Contains(string(b), "local_address") {
			continue
		}
		readable = true
		parseListen(string(b), listen)
	}
	return listen, readable
}

// netBase : le dossier dont net/ décrit les sockets de la machine : procDir pour l'hôte (celui
// du collecteur), procDir/<init> pour un invité (l'espace réseau de son init).
func netBase(procDir, init string) string {
	if init == "" {
		return procDir
	}
	return filepath.Join(procDir, init)
}

// readProcess lit un processus du catalogue (ok faux pour tout autre processus, pour un
// processus d'un conteneur ou pour un zombie).
func readProcess(rt *rootfs.Root, dir string, host hostIDs, wanted map[string]bool, listen map[string]string) (Process, bool) {
	pid, err := strconv.Atoi(filepath.Base(dir))
	if err != nil || pid <= 0 {
		return Process{}, false
	}
	b, err := os.ReadFile(filepath.Join(dir, "comm"))
	if err != nil {
		return Process{}, false
	}
	name := strings.TrimSpace(string(b))
	if !wanted[name] {
		return Process{}, false
	}
	if zombie(dir) {
		return Process{}, false
	}
	origin := procOrigin(rt, dir, host)
	if origin == originOther {
		return Process{}, false // conteneur
	}
	p := Process{PID: pid, Name: name, Exe: readLink(filepath.Join(dir, "exe")), Open: filepath.Join(dir, "exe"), Host: origin == originHost}
	if name == exeJava {
		// Une application Java parmi d'autres : seule sa classe principale dit si c'est un
		// serveur du catalogue. Sa ligne de commande est longue (options de la JVM, chemins des
		// modules), la classe vient à la fin.
		cmd := readCmdline(filepath.Join(dir, "cmdline"), 64<<10)
		if p.Name = javaProduct(cmd); p.Name == "" {
			return Process{}, false
		}
		p.Args = splitArgs(cmd, 512)
	} else {
		p.Args = splitArgs(readCmdline(filepath.Join(dir, "cmdline"), 4096), 64)
	}
	p.Listen = socketsOf(filepath.Join(dir, "fd"), listen)
	return p, true
}

// readCmdline : la ligne de commande brute d'un processus (arguments séparés par NUL), limit
// octets au plus.
func readCmdline(p string, limit int) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	b := make([]byte, limit)
	n, _ := io.ReadFull(f, b)
	return strings.TrimRight(string(b[:n]), "\x00")
}

// splitArgs : les arguments d'une ligne de commande brute, limit au plus (nil : vide).
func splitArgs(cmd string, limit int) []string {
	if cmd == "" {
		return nil
	}
	args := strings.Split(cmd, "\x00")
	if len(args) > limit {
		args = args[:limit]
	}
	return args
}

func readLink(p string) string {
	s, _ := os.Readlink(p)
	return s
}

// socketsOf : les adresses en écoute des descripteurs de fdDir.
func socketsOf(fdDir string, listen map[string]string) []string {
	fds, err := os.ReadDir(fdDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, fd := range fds {
		l := readLink(filepath.Join(fdDir, fd.Name()))
		inode, ok := strings.CutPrefix(l, "socket:[")
		if !ok {
			continue
		}
		if a, ok := listen[strings.TrimSuffix(inode, "]")]; ok && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	slices.Sort(out)
	return out
}

// parseListen ajoute à out les sockets en écoute (état 0A) d'un fichier /proc/net/tcp[6] :
// inode → adresse.
func parseListen(body string, out map[string]string) {
	sc := bufio.NewScanner(strings.NewReader(body))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fl := strings.Fields(sc.Text())
		// sl local_address rem_address st tx:rx tr:when retrnsmt uid timeout inode
		if len(fl) < 10 || fl[3] != "0A" {
			continue
		}
		host, port, ok := decodeAddr(fl[1])
		if !ok || fl[9] == "0" {
			continue
		}
		out[fl[9]] = net.JoinHostPort(host, strconv.FormatUint(port, 10))
	}
}

// decodeAddr lit « HEXIP:HEXPORT » de /proc/net : chaque mot de 32 bits de l'adresse est
// écrit dans l'ordre des octets de la machine (petit-boutiste).
func decodeAddr(s string) (host string, port uint64, ok bool) {
	ipHex, portHex, ok := strings.Cut(s, ":")
	if !ok || (len(ipHex) != 8 && len(ipHex) != 32) {
		return "", 0, false
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return "", 0, false
	}
	raw := make([]byte, len(ipHex)/2)
	for i := range raw {
		v, err := strconv.ParseUint(ipHex[2*i:2*i+2], 16, 8)
		if err != nil {
			return "", 0, false
		}
		raw[i] = byte(v)
	}
	for w := 0; w+4 <= len(raw); w += 4 {
		raw[w], raw[w+1], raw[w+2], raw[w+3] = raw[w+3], raw[w+2], raw[w+1], raw[w]
	}
	a, _ := netip.AddrFromSlice(raw)
	return a.Unmap().String(), port, true
}

// PublicAddr : une adresse d'écoute joignable de l'extérieur, c'est-à-dire liée à toutes les
// interfaces (0.0.0.0, ::) ou à une adresse publique. Un pare-feu peut encore la filtrer :
// Argonis ne le voit pas.
func PublicAddr(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return a.IsUnspecified() || PublicIP(a)
}

// Public : au moins une adresse joignable de l'extérieur.
func Public(listen []string) bool {
	return slices.ContainsFunc(listen, PublicAddr)
}

// LoopbackOnly : au moins une adresse, et toutes sur la boucle locale (127.0.0.0/8, ::1) :
// le service n'est joignable que depuis la machine.
func LoopbackOnly(listen []string) bool {
	return len(listen) > 0 && !slices.ContainsFunc(listen, func(l string) bool {
		host, _, err := net.SplitHostPort(l)
		if err != nil {
			return true
		}
		a, err := netip.ParseAddr(host)
		return err != nil || !a.Unmap().IsLoopback()
	})
}

// Port : le port d'une adresse d'écoute (« 0.0.0.0:5432 » → « 5432 »).
func Port(listen string) string {
	_, p, _ := net.SplitHostPort(listen)
	return p
}
