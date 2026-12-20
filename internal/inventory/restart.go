package inventory

import (
	"bufio"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// StaleServices relève, sous la racine d'un hôte inventorié, les unités systemd dont un
// processus garde en mémoire une bibliothèque ou un programme supprimé du disque : une mise à
// jour l'a remplacé, mais le service n'a pas redémarré et tourne encore avec l'ancien code.
// Seuls /proc/<pid>/cgroup et /proc/<pid>/maps sont lus ; rien n'est exécuté. Les conteneurs
// (docker-….scope, kubepods), les sessions et le système d'init ne sont pas des services : ils
// sont laissés de côté. Sans /proc sous la racine, rien n'est conclu.
func StaleServices(root string) []string {
	proc := filepath.Join(root, "proc")
	ents, err := os.ReadDir(proc)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if !isPID(e.Name()) {
			continue
		}
		dir := filepath.Join(proc, e.Name())
		unit := serviceUnit(filepath.Join(dir, "cgroup"))
		if unit == "" || slices.Contains(out, unit) {
			continue
		}
		if mapsStale(filepath.Join(dir, "maps")) {
			out = append(out, unit)
		}
	}
	slices.Sort(out)
	return out
}

func isPID(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// serviceUnit : l'unité « .service » de system.slice où tourne un processus ("" : ailleurs).
// cgroup v2 : « 0::/system.slice/nginx.service » ; v1 : « 1:name=systemd:/system.slice/… ».
func serviceUnit(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for l := range strings.Lines(string(b)) {
		l = strings.TrimSpace(l)
		if !strings.HasPrefix(l, "0::") && !strings.Contains(l, ":name=systemd:") {
			continue
		}
		cg := l[strings.LastIndexByte(l, ':')+1:]
		rest, ok := strings.CutPrefix(cg, "/system.slice/")
		if !ok {
			return ""
		}
		unit, _, _ := strings.Cut(rest, "/")
		if strings.HasSuffix(unit, ".service") {
			return unit
		}
		return ""
	}
	return ""
}

// mapsStale : le processus a en mémoire un fichier de code supprimé du disque (« (deleted) »)
// sous un chemin de programmes ou de bibliothèques. Les fichiers temporaires, mémoires
// partagées et memfd ne comptent pas.
func mapsStale(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }() // lecture seule : la fermeture n'a rien à signaler
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		l := sc.Text()
		file, ok := strings.CutSuffix(l, " (deleted)")
		if !ok {
			continue
		}
		i := strings.IndexByte(file, '/')
		if i < 0 {
			continue
		}
		file = file[i:]
		for _, dir := range []string{"/usr/", "/lib", "/bin/", "/sbin/", "/opt/"} {
			if strings.HasPrefix(file, dir) {
				return true
			}
		}
	}
	return false
}
