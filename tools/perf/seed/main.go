// Commande seed : crée la base de mesure de tools/perf (jeu « Realistic » de storetest, environ
// 75 000 constats), avec une analyse complète réussie à l'instant pour que le collecteur n'en
// relance pas une.
//
//	go run ./tools/perf/seed <chemin.db> [travail]
//
// « travail » génère plutôt le parc du travail (storetest.Work : 20 machines, 5 clusters k3s,
// 600 cibles).
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

func main() {
	sc := storetest.Realistic
	switch {
	case len(os.Args) == 3 && os.Args[2] == "travail":
		sc = storetest.Work
	case len(os.Args) != 2:
		fmt.Fprintln(os.Stderr, "usage : seed <chemin.db> [travail]")
		os.Exit(2)
	}
	if err := seed(context.Background(), os.Args[1], sc); err != nil {
		fmt.Fprintln(os.Stderr, "seed :", err)
		os.Exit(1)
	}
}

func seed(ctx context.Context, path string, sc storetest.Scale) (err error) {
	st, err := store.Open(ctx, path)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := st.Close(); err == nil {
			err = cerr
		}
	}()
	if err := storetest.Seed(ctx, st, sc, 1); err != nil {
		return err
	}
	id, err := st.StartScan(ctx, "full")
	if err != nil {
		return err
	}
	return st.FinishScan(ctx, id, "ok", "")
}
