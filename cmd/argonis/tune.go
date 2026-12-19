package main

import (
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
)

// tuneRuntime borne ce que le processus prend à l'hôte, sauf si l'administrateur a
// déjà décidé (GOMEMLIMIT, GOMAXPROCS) :
//   - memLimit : limite « souple » de mémoire du runtime Go. Elle ne tue rien : le
//     ramasse-miettes travaille plus tôt et plus souvent pour rester dessous, ce qui
//     coupe les pics de mémoire pour un coût de CPU minime ;
//   - maxProcs : nombre de cœurs utilisables, pour ne pas saturer un hôte partagé ; le quota
//     CPU du service ou du conteneur, s'il est plus bas, l'emporte.
func tuneRuntime(memLimit int64, maxProcs int) {
	if os.Getenv("GOMEMLIMIT") == "" {
		b, _ := os.ReadFile("/proc/self/cgroup")
		debug.SetMemoryLimit(memLimitFor(memLimit, cgroupMemLimit("/sys/fs/cgroup", string(b))))
	}
	if os.Getenv("GOMAXPROCS") == "" {
		// runtime.GOMAXPROCS(0) vaut déjà le quota CPU du cgroup quand il y en a un (Go 1.25+).
		if n := procsFor(maxProcs, runtime.GOMAXPROCS(0)); n != runtime.GOMAXPROCS(0) {
			runtime.GOMAXPROCS(n)
		}
	}
}

// procsFor renvoie le plus petit du plafond voulu et de la valeur que le runtime a déduite du
// quota CPU du cgroup (0 : inconnue).
func procsFor(def, fromRuntime int) int {
	if fromRuntime <= 0 {
		return def
	}
	return min(def, fromRuntime)
}

// useTmpDir envoie aussi les fichiers temporaires des bibliothèques dans dir.
// SCALIBR écrit le contenu extrait d'une image (1,6 Go pour une image de 2,5 Go)
// dans os.TempDir() : sans cela il part dans /tmp, souvent un tmpfs (Debian 13,
// Fedora, Arch…), donc en RAM, sans apparaître dans la mémoire du processus.
// TMPDIR posé par l'administrateur reste prioritaire.
func useTmpDir(dir string) {
	if dir == "" || os.Getenv("TMPDIR") != "" {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err == nil {
		_ = os.Setenv("TMPDIR", dir)
	}
}

// memLimitFor borne la limite souple du runtime sous celle du cgroup (conteneur, MemoryMax ou
// MemoryHigh du service) : 85 %, pour que le ramasse-miettes s'active avant que le noyau ne
// tue le processus. Sans limite connue, ou si elle est plus large, la valeur par défaut reste.
func memLimitFor(def, cgroup int64) int64 {
	if cgroup <= 0 {
		return def
	}
	return min(def, max(cgroup/100*85, 64<<20))
}

// cgroupMemLimit renvoie la plus basse des limites mémoire (memory.max, memory.high) du cgroup du
// processus et de ses parents (cgroup v2), ou 0 si elle est inconnue ou absente. root est
// /sys/fs/cgroup et self le contenu de /proc/self/cgroup.
func cgroupMemLimit(root, self string) int64 {
	rel := cgroupPath(self)
	if rel == "" {
		return 0
	}
	var limit int64
	for dir := filepath.Clean("/" + rel); ; dir = filepath.Dir(dir) {
		if n := dirMemLimit(root, dir); n > 0 && (limit == 0 || n < limit) {
			limit = n
		}
		if dir == "/" || dir == "." {
			return limit
		}
	}
}

// cgroupPath : le chemin du cgroup v2 du processus (ligne « 0:: » de /proc/self/cgroup).
func cgroupPath(self string) string {
	rel := ""
	for _, l := range strings.Split(self, "\n") {
		if p, ok := strings.CutPrefix(l, "0::"); ok {
			rel = strings.TrimSpace(p)
		}
	}
	return rel
}

// dirMemLimit : la plus basse des limites memory.max et memory.high d'un cgroup, ou 0.
func dirMemLimit(root, dir string) int64 {
	var limit int64
	for _, f := range []string{"memory.max", "memory.high"} {
		b, err := os.ReadFile(filepath.Join(root, dir, f))
		if err != nil {
			continue
		}
		if n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil && n > 0 && (limit == 0 || n < limit) {
			limit = n
		}
	}
	return limit
}
