package inventory

import (
	"bufio"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/google/osv-scalibr/semantic"
)

// Kernel décrit le noyau qui tourne sur la machine.
type Kernel struct {
	Release string // « 6.8.0-155-generic » (uname -r)
	// Packages : « source version » des paquets dpkg de ce noyau (« linux 6.8.0-155.155 »).
	// Un paquet de la même source dans une autre version est un ancien noyau resté installé.
	Packages []string
	// RebootRequired : un redémarrage est en attente : /var/run/reboot-required (Ubuntu), ou un
	// noyau plus récent que celui qui tourne est installé (Debian n'écrit pas ce fichier).
	RebootRequired bool
	// RebootPkgs : les paquets qui ont demandé le redémarrage (/var/run/reboot-required.pkgs).
	RebootPkgs []string
	// Livepatch : les correctifs à chaud actifs (/sys/kernel/livepatch : « lkp_Ubuntu_…_103 »).
	Livepatch []string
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
	k := Kernel{Release: firstLine(osrelease), Livepatch: livepatches(root)}
	for _, p := range []string{"var/run/reboot-required", "run/reboot-required"} {
		if _, err := os.Stat(filepath.Join(root, p)); err == nil {
			k.RebootRequired = true
			k.RebootPkgs = lines(filepath.Join(root, p+".pkgs"), 32)
			break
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
	var images kernelImages
	flush := func() {
		if e, ok := st.kernelEntry(k.Release); ok && !seen[e] {
			seen[e] = true
			k.Packages = append(k.Packages, e)
		}
		images.add(&st, k.Release)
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
	// Dans un conteneur (LXC, systemd-nspawn), le noyau qui tourne est celui de l'hôte : une image
	// installée dans le conteneur n'y démarrera jamais.
	k.RebootRequired = k.RebootRequired || !inContainer(root) && images.newerInstalled()
	return k
}

// livepatches : les correctifs à chaud que le noyau dit actifs.
func livepatches(root string) []string {
	files, _ := filepath.Glob(filepath.Join(root, "sys/kernel/livepatch/*/enabled")) // motif fixe : jamais d'erreur
	var out []string
	for _, f := range files {
		if firstLine([]string{f}) == "1" && len(out) < 16 {
			out = append(out, filepath.Base(filepath.Dir(f)))
		}
	}
	return out
}

// inContainer : systemd a reconnu un conteneur au démarrage (il écrit son genre dans
// /run/systemd/container ; rien n'est exécuté pour le savoir).
func inContainer(root string) bool {
	return firstLine([]string{filepath.Join(root, "run/systemd/container")}) != ""
}

// kernelImages : les images de noyau installées (linux-image-6.12.48+deb13-amd64), pour savoir
// si une plus récente que celle qui tourne attend un redémarrage.
type kernelImages struct {
	running  string   // version dpkg de l'image qui tourne ("" : pas trouvée)
	versions []string // versions des autres images installées
}

func (ki *kernelImages) add(st *dpkgStanza, release string) {
	rest, ok := strings.CutPrefix(st.pkg, "linux-image-")
	rest = strings.TrimPrefix(rest, "unsigned-")
	// Une image porte la version du noyau (« 6.12… ») ; linux-image-amd64 n'est qu'un méta-paquet.
	if !ok || rest == "" || rest[0] < '0' || rest[0] > '9' || !strings.Contains(st.status, " installed") || st.version == "" {
		return
	}
	if rest == release {
		ki.running = st.version
		return
	}
	ki.versions = append(ki.versions, st.version)
}

// newerInstalled : une image installée est plus récente que celle qui tourne.
func (ki *kernelImages) newerInstalled() bool {
	if ki.running == "" {
		return false
	}
	cur, err := semantic.Parse(ki.running, "Debian")
	if err != nil {
		return false
	}
	for _, v := range ki.versions {
		if pv, err := semantic.Parse(v, "Debian"); err == nil {
			if c, err := pv.Compare(cur); err == nil && c > 0 {
				return true
			}
		}
	}
	return false
}

// lines : les lignes non vides et distinctes d'un fichier, au plus n.
func lines(path string, n int) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for l := range strings.Lines(string(b)) {
		if l = strings.TrimSpace(l); l != "" && !slices.Contains(out, l) && len(out) < n {
			out = append(out, l)
		}
	}
	return out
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
