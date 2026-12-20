// Commande intrusion-demo : crée une base de démonstration du contrôle d'intrusion, pour voir
// dans le dashboard la mise en route d'un serveur Debian 12 neuf.
//
//	go run ./tools/intrusion-demo <chemin.db>
//	ARGONIS_DB=<chemin.db> ARGONIS_LISTEN=127.0.0.1:8585 go run ./cmd/argonis serve
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/LightInn/argonis/internal/intrusion/intrusiontest"
	"github.com/LightInn/argonis/internal/store"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage : intrusion-demo <chemin.db>")
		os.Exit(2)
	}
	if err := seed(context.Background(), os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "intrusion-demo :", err)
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
	now := time.Now().Add(-10 * time.Minute)
	return intrusiontest.Pass(ctx, st, "srv-neuf", intrusiontest.FreshDebian("debian", 1, "203.0.113.10"), now)
}
