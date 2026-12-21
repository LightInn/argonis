package services

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/LightInn/argonis/internal/rootfs"
)

// Programmes qui tiennent les ports en écoute, pour les nommer à côté du port dans le
// contrôle d'intrusion. Même lecture que l'écoute complète (ReadListenersOf) : les sockets de
// /proc/net, puis les descripteurs de chaque processus ; rien n'est exécuté.

// PortProcess : un processus qui tient une socket en écoute.
type PortProcess struct {
	Name string // nom court du processus (/proc/<pid>/comm)
	Exe  string // exécutable, chemin vu par le processus ("" : illisible)
	// Unit : l'unité systemd d'un programme de la machine, telle que son cgroup la nomme, instance
	// comprise (« nginx.service », « getty@tty1.service ») ; "" : aucune. UserUID : l'UID du
	// compte quand c'est une unité utilisateur (sous user@<uid>.service), qu'un compte nomme comme
	// il veut, jusqu'à prendre le nom d'une unité du système.
	Unit, UserUID string
	Host          bool // programme de la machine lue, pas d'un conteneur qu'elle fait tourner
	// Container : identifiant du conteneur (Docker, containerd, CRI-O) d'un programme qui n'est
	// pas de la machine, lu dans son cgroup ; PodUID : l'uid de son pod Kubernetes, s'il en a un.
	Container, PodUID string
}

// ReadPortProcessesOf lit, pour la machine dont init est le processus de référence dans
// procDir (voir ReadListenersOf), les processus qui tiennent chaque socket en écoute. La clé
// est l'adresse de Listener.Addr (« 0.0.0.0:22 », « udp/[::]:53 ») ; une socket sans
// processus lisible (noyau, descripteurs illisibles) n'y est pas. ok est faux quand /proc/net
// ou la liste des processus sont illisibles.
func ReadPortProcessesOf(procDir, init, root string) (out map[string][]PortProcess, ok bool) {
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
	out = map[string][]PortProcess{}
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		dir := filepath.Join(procDir, e.Name())
		var p *PortProcess
		eachSocket(filepath.Join(dir, "fd"), func(inode string) {
			addr, found := socks[inode]
			if !found {
				return
			}
			if p == nil {
				p = portProcess(rt, dir, host)
			}
			if !slices.Contains(out[addr], *p) {
				out[addr] = append(out[addr], *p)
			}
		})
	}
	return out, true
}

func portProcess(rt *rootfs.Root, dir string, host hostIDs) *PortProcess {
	o := ownerOf(rt, dir, host)
	p := &PortProcess{Exe: o.Exe, Host: o.Kind == ownerHost}
	if b, err := os.ReadFile(filepath.Join(dir, "comm")); err == nil {
		p.Name = strings.TrimSpace(string(b))
	}
	if p.Name == "" && o.Exe != "" {
		p.Name = filepath.Base(o.Exe)
	}
	b, err := os.ReadFile(filepath.Join(dir, "cgroup"))
	if err != nil {
		return p
	}
	if p.Host {
		p.Unit, p.UserUID = cgroupUnit(string(b))
	} else {
		p.Container, p.PodUID = containerOf(string(b))
	}
	return p
}

// cgroupUnit : l'unité systemd d'un /proc/<pid>/cgroup (hiérarchie unifiée), instance comprise :
// une unité du système, sous system.slice, ou une unité utilisateur, sous user@<uid>.service, avec
// l'UID de son compte. Une session ou un conteneur (« .scope »), ou une unité rangée ailleurs,
// n'en a pas : rien ne la vérifie.
func cgroupUnit(cgroup string) (unit, uid string) {
	for line := range strings.SplitSeq(strings.TrimSpace(cgroup), "\n") {
		_, cg, _ := strings.Cut(line, "::")
		if cg == "" {
			continue
		}
		parts := strings.Split(cg, "/")
		unit = parts[len(parts)-1]
		if !strings.HasSuffix(unit, ".service") {
			return "", ""
		}
		system := false
		for _, p := range parts[:len(parts)-1] {
			if u, ok := strings.CutPrefix(p, "user@"); ok {
				uid = strings.TrimSuffix(u, ".service")
			}
			system = system || p == "system.slice"
		}
		if uid == "" && !system {
			return "", ""
		}
		return unit, uid
	}
	return "", ""
}

var (
	// containerID : l'identifiant d'un conteneur au bout de son cgroup (« docker-<id>.scope »,
	// « cri-containerd-<id>.scope », « crio-<id>.scope », « /docker/<id> », « /kubepods/…/<id> »).
	containerID = regexp.MustCompile(`(?:^|[/-])([0-9a-f]{64})(?:\.scope)?$`)
	// podUID : l'uid du pod (« kubepods-burstable-pod<uid>.slice », tirets bas pour tirets, ou
	// « /kubepods/burstable/pod<uid>/ »).
	podUID = regexp.MustCompile(`pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12})`)
)

// containerOf lit dans un /proc/<pid>/cgroup l'identifiant du conteneur et l'uid du pod.
func containerOf(cgroup string) (id, pod string) {
	for line := range strings.SplitSeq(strings.TrimSpace(cgroup), "\n") {
		_, cg, _ := strings.Cut(line, "::")
		if cg == "" {
			continue // hiérarchie unifiée seulement
		}
		if m := containerID.FindStringSubmatch(cg); m != nil {
			id = m[1]
		}
		if m := podUID.FindStringSubmatch(cg); m != nil {
			pod = strings.ReplaceAll(m[1], "_", "-")
		}
		return id, pod
	}
	return "", ""
}

// DpkgOwners : pour chaque exécutable, le paquet binaire qui le livre (listes de fichiers de
// dpkg, lues sous root). Un exécutable hors paquet n'y est pas.
func DpkgOwners(root string, exes map[string]bool) (map[string]string, error) {
	return dpkgOwners(root, exes)
}
