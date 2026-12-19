// Commande seed : crée la base de mesure de tools/perf (jeu « Realistic » de storetest, environ
// 75 000 constats), avec une analyse complète réussie à l'instant pour que le collecteur n'en
// relance pas une.
//
//	go run ./tools/perf/seed <chemin.db>
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage : seed <chemin.db>")
		os.Exit(2)
	}
	if err := seed(context.Background(), os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "seed :", err)
		os.Exit(1)
	}
}

func seed(ctx context.Context, path string) (err error) {
	st, err := store.Open(ctx, path)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := st.Close(); err == nil {
			err = cerr
		}
	}()
	if err := storetest.Seed(ctx, st, storetest.Realistic, 1); err != nil {
		return err
	}
	id, err := st.StartScan(ctx, "full")
	if err != nil {
		return err
	}
	return st.FinishScan(ctx, id, "ok", "")
}
