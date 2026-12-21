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

	"github.com/LightInn/argonis/internal/intrusion"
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
	day := now.Add(-24 * time.Hour)
	fresh := func() *intrusiontest.Machine { return intrusiontest.FreshDebian("debian", 1, "203.0.113.10") }
	// Trois serveurs web neufs, semblables : leurs éléments à regarder se relisent une fois ;
	// web-3 a en plus la clé d'un outil de déploiement.
	for _, n := range []string{"web-1", "web-2"} {
		if err := intrusiontest.Pass(ctx, st, n, fresh(), now); err != nil {
			return err
		}
	}
	web3 := intrusiontest.FreshDebianFiles("debian", 1)
	web3["/home/debian/.ssh/authorized_keys"] += intrusiontest.PubKey(9, "deploy@ci") + "\n"
	if err := intrusiontest.Pass(ctx, st, "web-3", intrusiontest.NewMachine(web3), now); err != nil {
		return err
	}
	// db-1 : référence validée hier, rien n'a bougé depuis.
	if err := passValidatePass(ctx, st, "db-1", fresh(), fresh(), day, now); err != nil {
		return err
	}
	// backup-1 : référence validée hier ; depuis, une clé SSH inconnue, un service ajoutés et
	// /etc/sudoers modifié.
	changed := intrusiontest.FreshDebianFiles("debian", 1)
	changed["/root/.ssh/authorized_keys"] = intrusiontest.PubKey(7, "x@kali") + "\n"
	changed["/etc/sudoers"] += "debian ALL=(ALL) NOPASSWD: ALL\n"
	changed["/etc/systemd/system/dbus-update.service"] = "[Service]\nExecStart=/var/tmp/.cache/upd\n[Install]\nWantedBy=multi-user.target\n"
	if err := passValidatePass(ctx, st, "backup-1", fresh(), intrusiontest.NewMachine(changed), day, now); err != nil {
		return err
	}
	// srv-a : serveur Coolify en service depuis deux ans, sa référence se valide par lots.
	if err := intrusiontest.Pass(ctx, st, "srv-a", intrusiontest.FilledServer(), now); err != nil {
		return err
	}
	// vm-1 : machine virtuelle Incus, son journal ne se lit pas depuis l'hôte.
	return intrusiontest.Pass(ctx, st, "infra.vm-1", vmWithoutJournal{fresh()}, now)
}

func passValidatePass(ctx context.Context, st *store.Store, node string, before, after *intrusiontest.Machine, day, now time.Time) error {
	if err := intrusiontest.Pass(ctx, st, node, before, day); err != nil {
		return err
	}
	if err := intrusiontest.Validate(ctx, st, node, day.Add(time.Hour)); err != nil {
		return err
	}
	return intrusiontest.Pass(ctx, st, node, after, now)
}

// vmWithoutJournal : une machine virtuelle dont le journal n'est lisible que de l'intérieur.
type vmWithoutJournal struct{ *intrusiontest.Machine }

func (vmWithoutJournal) Journal(context.Context, []string, int, int64) ([]byte, error) { //nolint:unparam // l'interface JournalReader
	return nil, fmt.Errorf("machine virtuelle : son journal ne se lit que de l'intérieur : %w", intrusion.ErrUnsupported)
}
