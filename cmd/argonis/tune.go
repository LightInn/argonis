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
