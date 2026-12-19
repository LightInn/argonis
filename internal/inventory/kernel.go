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
	var k Kernel
	for _, p := range osrelease {
		if b, err := os.ReadFile(p); err == nil {
			if r := strings.TrimSpace(string(b)); r != "" {
				k.Release = r
				break
			}
		}
	}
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
	var pkg, status, source, version string
	flush := func() {
		defer func() { pkg, status, source, version = "", "", "", "" }()
		if pkg == "" || !strings.Contains(status, " installed") || version == "" {
			return
		}
		if !strings.HasPrefix(pkg, "linux-") || !strings.HasSuffix(pkg, "-"+k.Release) {
			return
		}
		name, ver := pkg, version
		if source != "" {
			name = source
			if i := strings.Index(source, " ("); i > 0 && strings.HasSuffix(source, ")") {
				name, ver = source[:i], source[i+2:len(source)-1]
			}
		}
		if e := name + " " + ver; !seen[e] {
			seen[e] = true
			k.Packages = append(k.Packages, e)
		}
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if key, v, ok := strings.Cut(line, ": "); ok {
			switch key {
			case "Package":
				pkg = v
			case "Status":
				status = v
			case "Source":
				source = v
			case "Version":
				version = v
			}
		}
	}
	flush()
	return k
}
