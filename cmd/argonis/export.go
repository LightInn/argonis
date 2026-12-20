package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"

	"github.com/LightInn/argonis/internal/collector"
	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/export"
	"github.com/LightInn/argonis/internal/store"
)

// staleAfter : au-delà, l'export prévient que la dernière analyse est ancienne.
const staleAfter = 2 * 24 * time.Hour

// runExport : `argonis export`, les constats de la base du principal en CSV ou en JSON.
func runExport(ctx context.Context, args []string) (err error) {
	fset := flag.NewFlagSet("argonis export", flag.ContinueOnError)
	format := fset.String("format", export.FormatCSV, "csv ou json")
	all := fset.Bool("all", false, "tous les constats : bruit et constats écartés compris (par défaut : les pertinents)")
	output := fset.String("output", "", "fichier à écrire (par défaut : la sortie standard)")
	sepFlag := fset.String("sep", ",", "séparateur des colonnes du CSV : « , », « ; » (Excel en français) ou « tab »")
	folder := fset.String("dossier", "", "seulement les cibles de ce dossier (« - » : celles sans dossier)")
	if err := fset.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fset.NArg() > 0 {
		return fmt.Errorf("argument inattendu : %s", fset.Arg(0))
	}
	if *format != export.FormatCSV && *format != export.FormatJSON {
		return fmt.Errorf("--format %q : csv ou json", *format)
	}
	sep, err := export.ParseSep(*sepFlag)
	if err != nil {
		return err
	}
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	st, err := openExportStore(ctx, cfg.DBPath)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, st.Close()) }()
	var out io.Writer = os.Stdout
	if *output != "" {
		f, err := os.Create(*output)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, f.Close()) }()
		out = f
	}
	if err := exportFindings(inFolder(ctx, *folder), st, out, *format, sep, *all); err != nil {
		return err
	}
	last, err := st.LastSuccess(ctx, collector.KindMatch)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(os.Stderr, freshness(last, time.Now()))
	return err
}

// inFolder restreint les lectures à un dossier ("" : toutes).
func inFolder(ctx context.Context, folder string) context.Context {
	if folder == "" {
		return ctx
	}
	return store.WithFolder(ctx, folder)
}

// openExportStore ouvre la base en lecture seule, avec un message qui dit quoi faire.
func openExportStore(ctx context.Context, path string) (*store.Store, error) {
	st, err := store.OpenReadOnly(ctx, path)
	switch {
	case err == nil:
		return st, nil
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("pas de base Argonis à %s : cette machine n'est pas le principal, ou le collecteur n'a jamais tourné (ARGONIS_DB pour une autre base)", path)
	case errors.Is(err, fs.ErrPermission):
		return nil, fmt.Errorf("droits insuffisants pour lire %s : lancez sudo -u argonis argonis export (ou en root)", path)
	}
	return nil, err
}

// freshness dit de quand datent les données exportées, sur la sortie d'erreur (la sortie
// standard porte le fichier).
func freshness(last, now time.Time) string {
	if last.IsZero() {
		return "attention : aucune analyse réussie dans cette base, l'export est vide ou incomplet"
	}
	msg := "données de la dernière analyse réussie : " + last.Local().Format("02/01/2006 15:04")
	if age := now.Sub(last); age > staleAfter {
		msg = fmt.Sprintf("attention : %s, il y a %d jours ; le collecteur tourne-t-il ? (systemctl status argonis-collector)", msg, int(age.Hours()/24))
	}
	return msg
}

// exportFindings écrit les constats retenus par export.Filter.
func exportFindings(ctx context.Context, st *store.Store, w io.Writer, format string, sep rune, all bool) error {
	found, err := st.FindingRefs(ctx, export.Filter(all))
	if err != nil {
		return err
	}
	return export.Findings(w, format, sep, found)
}
