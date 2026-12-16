package main

import (
	"os"
	"runtime"
	"runtime/debug"
)

// tuneRuntime borne ce que le processus prend à l'hôte, sauf si l'administrateur a
// déjà décidé (GOMEMLIMIT, GOMAXPROCS) :
//   - memLimit : limite « souple » de mémoire du runtime Go. Elle ne tue rien : le
//     ramasse-miettes travaille plus tôt et plus souvent pour rester dessous, ce qui
//     coupe les pics de mémoire pour un coût de CPU minime ;
//   - maxProcs : nombre de cœurs utilisables, pour ne pas saturer un hôte partagé.
func tuneRuntime(memLimit int64, maxProcs int) {
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(memLimit)
	}
	if os.Getenv("GOMAXPROCS") == "" && runtime.NumCPU() > maxProcs {
		runtime.GOMAXPROCS(maxProcs)
	}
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
