package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/export"
	"github.com/LightInn/argonis/internal/store"
)

// runExport : `argonis export`, les constats de la base du principal en CSV ou en JSON.
func runExport(ctx context.Context, args []string) (err error) {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	format := fs.String("format", export.FormatCSV, "csv ou json")
	all := fs.Bool("all", false, "tous les constats : bruit et constats écartés compris (par défaut : les pertinents)")
	output := fs.String("output", "", "fichier à écrire (par défaut : la sortie standard)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("argument inattendu : %s", fs.Arg(0))
	}
	if *format != export.FormatCSV && *format != export.FormatJSON {
		return fmt.Errorf("--format %q : csv ou json", *format)
	}
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	st, err := store.OpenReadOnly(ctx, cfg.DBPath)
	if err != nil {
		return fmt.Errorf("%w (lancez argonis export sur le principal, en root ou avec sudo -u argonis)", err)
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
	return exportFindings(ctx, st, out, *format, *all)
}

// exportFindings écrit les constats retenus par export.Filter.
func exportFindings(ctx context.Context, st *store.Store, w io.Writer, format string, all bool) error {
	found, err := st.FindingRefs(ctx, export.Filter(all))
	if err != nil {
		return err
	}
	return export.Findings(w, format, found)
}
