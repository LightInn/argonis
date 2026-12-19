package inventory

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

// Kernel décrit le noyau qui tourne sur la machine.
type Kernel struct {
	Release string // « 6.8.0-155-generic » (uname -r)
	// Packages : « source version » des paquets dpkg de ce noyau (« linux 6.8.0-155.155 »).
	// Un paquet de la même source dans une autre version est un ancien noyau resté installé.
	Packages []string
	// RebootRequired : un redémarrage est en attente (/var/run/reboot-required) : un noyau
	// plus récent est installé sans être démarré.
	RebootRequired bool
}

// RunningKernel relève le noyau en cours sous la racine d'un hôte inventorié. Si cette racine
// ne montre pas /proc (hôte monté dans un conteneur), il lit celui du processus : le noyau est
// le même. Un noyau dont aucun paquet dpkg n'est reconnu ne conclut rien (Packages vide).
func RunningKernel(root string) Kernel {
	return runningKernel(root, filepath.Join(root, "proc/sys/kernel/osrelease"), "/proc/sys/kernel/osrelease")
}

// RunningKernelAt : comme RunningKernel, sans repli sur le /proc du processus (tests).
func RunningKernelAt(root string) Kernel {
	return runningKernel(root, filepath.Join(root, "proc/sys/kernel/osrelease"))
}

func runningKernel(root string, osrelease ...string) Kernel {
	k := Kernel{Release: firstLine(osrelease)}
	for _, p := range []string{"var/run/reboot-required", "run/reboot-required"} {
		if _, err := os.Stat(filepath.Join(root, p)); err == nil {
			k.RebootRequired = true
		}
	}
	if k.Release == "" {
		return k
	}
	f, err := os.Open(filepath.Join(root, "var/lib/dpkg/status"))
	if err != nil {
		return k
	}
	defer func() { _ = f.Close() }() // lecture seule : la fermeture n'a rien à signaler
	seen := map[string]bool{}
	var st dpkgStanza
	flush := func() {
		if e, ok := st.kernelEntry(k.Release); ok && !seen[e] {
			seen[e] = true
			k.Packages = append(k.Packages, e)
		}
		st = dpkgStanza{}
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		st.set(line)
	}
	flush()
	return k
}

// firstLine renvoie le contenu du premier de ces fichiers qui en a un.
func firstLine(paths []string) string {
	for _, p := range paths {
		if b, err := os.ReadFile(p); err == nil {
			if r := strings.TrimSpace(string(b)); r != "" {
				return r
			}
		}
	}
	return ""
}

// dpkgStanza est une entrée de /var/lib/dpkg/status, réduite aux champs utiles.
type dpkgStanza struct{ pkg, status, source, version string }

// set lit une ligne « Champ: valeur ».
func (st *dpkgStanza) set(line string) {
	key, v, ok := strings.Cut(line, ": ")
	if !ok {
		return
	}
	switch key {
	case "Package":
		st.pkg = v
	case "Status":
		st.status = v
	case "Source":
		st.source = v
	case "Version":
		st.version = v
	}
}

// kernelEntry : « paquet-source version » si l'entrée est un paquet installé du noyau release.
func (st *dpkgStanza) kernelEntry(release string) (string, bool) {
	if st.pkg == "" || !strings.Contains(st.status, " installed") || st.version == "" {
		return "", false
	}
	if !strings.HasPrefix(st.pkg, "linux-") || !strings.HasSuffix(st.pkg, "-"+release) {
		return "", false
	}
	name, ver := st.pkg, st.version
	if st.source != "" {
		name = st.source
		if i := strings.Index(st.source, " ("); i > 0 && strings.HasSuffix(st.source, ")") {
			name, ver = st.source[:i], st.source[i+2:len(st.source)-1]
		}
	}
	return name + " " + ver, true
}
