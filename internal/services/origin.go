package services

import (
	"bytes"
	"cmp"
	"os"
	"path/filepath"
	"strings"

	"github.com/LightInn/argonis/internal/rootfs"
)

// Origine d'un processus lu dans un /proc (procOrigin).
const (
	originUnknown = iota // rien pour trancher : peut-être l'hôte, peut-être un conteneur
	originHost           // un programme de l'hôte, isolé ou non par systemd
	originOther          // un conteneur (Docker, Incus, pod)
)

// hostIDs : les espaces de noms du processus de référence de la machine lue, auxquels se
// comparent ceux des processus : PID 1 pour l'hôte, l'init d'un conteneur invité (init).
type hostIDs struct{ mnt, pid string }

func readHostIDs(procDir, init string) hostIDs {
	ref := cmp.Or(init, "1")
	return hostIDs{
		mnt: readLink(filepath.Join(procDir, ref, "ns", "mnt")),
		pid: readLink(filepath.Join(procDir, ref, "ns", "pid")),
	}
}

// procOrigin : d'où vient le processus dir ; rt est la racine des fichiers de la machine lue
// (celle d'un invité : un lien qu'il y pose ne mène pas à l'hôte).
//
// L'espace de montage ne suffit pas à reconnaître un conteneur : systemd en donne un propre à
// tout service durci (ProtectSystem, PrivateTmp, ReadWritePaths…), comme redis-server, mariadb
// ou elasticsearch de Debian. Un conteneur a son espace de PID, ou tourne depuis un fichier de
// son image ; un service durci partage l'espace de PID de l'hôte et tourne depuis un fichier de
// l'hôte (même périphérique, même inode). Quand rien ne tranche, l'origine reste inconnue :
// l'appelant ne conclut ni « de l'hôte » ni « absent ».
func procOrigin(rt *rootfs.Root, dir string, host hostIDs) int {
	if host.mnt == "" {
		return originUnknown // espaces de PID 1 illisibles (collecteur sans CAP_SYS_PTRACE)
	}
	switch mnt := readLink(filepath.Join(dir, "ns", "mnt")); mnt {
	case "":
		return originUnknown
	case host.mnt:
		return originHost
	}
	pid := readLink(filepath.Join(dir, "ns", "pid"))
	if host.pid != "" && pid != "" && pid != host.pid {
		return originOther
	}
	exe, deleted := strings.CutSuffix(readLink(filepath.Join(dir, "exe")), " (deleted)")
	switch {
	case exe == "":
		return originUnknown
	case deleted:
		// Remplacé depuis son démarrage (mise à jour sans redémarrage) : plus de fichier à
		// comparer. Le cgroup d'une unité systemd, dans l'espace de PID de l'hôte, suffit ; un
		// conteneur est dans un « .scope » ou un cgroup à lui.
		if host.pid != "" && pid == host.pid && strings.HasSuffix(unitOf(dir), ".service") {
			return originHost
		}
		return originUnknown
	}
	running, err := os.Stat(filepath.Join(dir, "exe"))
	if err != nil {
		return originUnknown
	}
	if onHost, err := rt.Stat(exe); err == nil && os.SameFile(running, onHost) {
		return originHost
	}
	return originOther
}

// zombie : le processus est terminé, en attente de son parent (état Z de /proc/<pid>/stat). Il
// n'a plus ni espace de noms ni descripteur : il ne tourne pas.
func zombie(dir string) bool {
	b, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return false
	}
	// « 400 (nom) Z … » : le nom peut contenir espaces et parenthèses, l'état suit la dernière.
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return false
	}
	f := strings.Fields(string(b[i+1:]))
	return len(f) > 0 && (f[0] == "Z" || f[0] == "X")
}
