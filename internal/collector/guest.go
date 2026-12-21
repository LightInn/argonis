package collector

import (
	"cmp"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// provenInit : le /proc, vu de l'hôte (sous root, ARGONIS_HOST_ROOT), du processus pid s'il est
// prouvé être l'init d'un invité : son cgroup contient, éléments consécutifs, l'un des chemins
// attendus (« lxc.payload.web1 », ou « lxc » puis « 101 »). "" sinon : PID inconnu, réutilisé
// par un autre processus, ou collecteur dans un autre espace de PID que l'hôte.
func provenInit(root string, pid int, want ...[]string) string {
	if pid <= 0 {
		return ""
	}
	p := filepath.Join(cmp.Or(root, "/"), "proc", strconv.Itoa(pid))
	b, err := os.ReadFile(filepath.Join(p, "cgroup"))
	if err != nil {
		return ""
	}
	for l := range strings.Lines(string(b)) {
		l = strings.TrimSpace(l)
		cg := l[strings.LastIndexByte(l, ':')+1:] // « 0::/lxc.payload.web1 », « 4:memory:/lxc/101 »
		parts := strings.Split(cg, "/")
		for _, w := range want {
			for i := range parts {
				if len(w) > 0 && i+len(w) <= len(parts) && slices.Equal(parts[i:i+len(w)], w) {
					return p
				}
			}
		}
	}
	return ""
}
