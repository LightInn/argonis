package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
)

// runSettings : `argonis settings repair|export|import`. repair répare les réglages
// enregistrés en base (meta.settings) : illisibles, ils ferment le mot de passe dès qu'une
// passkey existe, et le dashboard ne peut plus les corriger. export et import sont la
// sauvegarde des réglages, pour installer un second serveur à l'identique.
func runSettings(ctx context.Context, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "export":
			return settingsExport(ctx, args[1:], os.Stdout, os.Stderr)
		case "import":
			return settingsImport(ctx, args[1:], os.Stdin, os.Stdout)
		}
	}
	if len(args) != 1 || args[0] != "repair" {
		return errors.New("usage : argonis settings repair | export | import (voir argonis help)")
	}
	return runRepair(ctx)
}

func runRepair(ctx context.Context) (err error) {
	cfg, st, err := openStore(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, st.Close()) }()
	return settingsRepair(ctx, st, filepath.Dir(cfg.DBPath), time.Now(), os.Stdout)
}

// settingsRepair met de côté des réglages illisibles, dans un fichier à côté de la base, puis
// les efface : les valeurs des fichiers /etc/argonis/*.env reprennent la main.
//
// La commande tourne en root, mais le dossier de la base est aussi celui de l'utilisateur web,
// qui peut y poser des liens symboliques et choisir le contenu de meta.settings. La copie ne
// suit donc aucun lien : os.CreateTemp crée un fichier neuf (O_EXCL, refus de tout chemin
// existant, lien compris), en 0600, sous un nom au suffixe aléatoire qu'on ne peut semer
// d'avance.
func settingsRepair(ctx context.Context, st *store.Store, dir string, now time.Time, out io.Writer) error {
	raw, err := st.Meta(ctx, settings.MetaKey)
	if err != nil {
		return err
	}
	if raw == "" || json.Valid([]byte(raw)) {
		_, err := fmt.Fprintln(out, "Les réglages enregistrés sont lisibles : rien à réparer.")
		return err
	}
	f, err := os.CreateTemp(dir, "reglages-illisibles-"+now.Format("20060102-150405")+"-*.json")
	if err != nil {
		return fmt.Errorf("copie des réglages illisibles : %w", err)
	}
	backup := f.Name()
	if _, err := f.WriteString(raw); err != nil {
		return errors.Join(fmt.Errorf("copie des réglages illisibles : %w", err), f.Close())
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("copie des réglages illisibles : %w", err)
	}
	if err := st.SetMeta(ctx, settings.MetaKey, ""); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Réglages illisibles mis de côté dans %s, puis effacés.\n"+
		"Le dashboard reprend les valeurs de /etc/argonis/*.env : rechargez la page de connexion.\n"+
		"Ce qui avait été réglé depuis le dashboard (destinations d'alerte, adresse du dashboard…) est à refaire ; le fichier en garde la trace.\n", backup)
	return err
}
