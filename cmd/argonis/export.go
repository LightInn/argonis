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

// exportFlags : les options de `argonis export`.
type exportFlags struct {
	format, output, folder, label string
	all                           bool
	sep                           rune
	since                         time.Time // début de « Corrigé » (md) ; zéro : trente jours
}

func parseExport(args []string) (exportFlags, error) {
	var x exportFlags
	fset := flag.NewFlagSet("argonis export", flag.ContinueOnError)
	fset.StringVar(&x.format, "format", export.FormatCSV, "csv ou json (les constats), md (l'état de la flotte en Markdown, pour un ticket)")
	fset.BoolVar(&x.all, "all", false, "tous les constats : bruit et constats écartés compris (par défaut : les pertinents)")
	fset.StringVar(&x.output, "output", "", "fichier à écrire (par défaut : la sortie standard)")
	sepFlag := fset.String("sep", ",", "séparateur des colonnes du CSV : « , », « ; » (Excel en français) ou « tab »")
	fset.StringVar(&x.folder, "dossier", "", "seulement les cibles de ce dossier (« - » : celles sans dossier)")
	fset.StringVar(&x.label, "etiquette", "", "seulement les cibles qui portent cette étiquette (env:prod…)")
	sinceFlag := fset.String("depuis", "", "début de la section « Corrigé » de l'état en Markdown, AAAA-MM-JJ (par défaut : il y a trente jours)")
	if err := fset.Parse(args); err != nil {
		return x, err
	}
	if *sinceFlag != "" {
		d, err := time.ParseInLocation(time.DateOnly, *sinceFlag, time.Local)
		if err != nil || d.After(time.Now()) {
			return x, fmt.Errorf("--depuis %q : une date passée, AAAA-MM-JJ", *sinceFlag)
		}
		x.since = d
	}
	if fset.NArg() > 0 {
		return x, fmt.Errorf("argument inattendu : %s", fset.Arg(0))
	}
	if x.format != export.FormatCSV && x.format != export.FormatJSON && x.format != export.FormatMarkdown {
		return x, fmt.Errorf("--format %q : csv, json ou md", x.format)
	}
	var err error
	x.sep, err = export.ParseSep(*sepFlag)
	return x, err
}

// runExport : `argonis export`, les constats de la base du principal en CSV ou en JSON.
func runExport(ctx context.Context, args []string) (err error) {
	x, err := parseExport(args)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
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
	if x.output != "" {
		f, err := os.Create(x.output)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, f.Close()) }()
		out = f
	}
	if err := exportWith(inFolder(ctx, x.folder, x.label), st, out, x, cfg.DashboardURL); err != nil {
		return err
	}
	last, err := st.LastSuccess(ctx, collector.KindMatch)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(os.Stderr, cfg.Place.Say(freshness(last, time.Now())))
	return err
}

// inFolder restreint les lectures à un dossier et à une étiquette ("" : toutes).
func inFolder(ctx context.Context, folder, label string) context.Context {
	if folder != "" {
		ctx = store.WithFolder(ctx, folder)
	}
	if label != "" {
		ctx = store.WithLabel(ctx, label)
	}
	return ctx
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

// exportWith écrit les constats, ou l'état de la flotte en Markdown (link : l'adresse du
// dashboard, pour le lien du rapport).
func exportWith(ctx context.Context, st *store.Store, w io.Writer, x exportFlags, link string) error {
	if x.format != export.FormatMarkdown {
		return exportFindings(ctx, st, w, x.format, x.sep, x.all)
	}
	now := time.Now()
	since := x.since
	if since.IsZero() {
		since = export.DefaultSince(now)
	}
	s, err := export.LoadFleet(ctx, st, now, since)
	if err != nil {
		return err
	}
	s.Link, s.Version = link, version
	return export.WriteMarkdown(w, s)
}

// exportFindings écrit les constats retenus par export.Filter.
func exportFindings(ctx context.Context, st *store.Store, w io.Writer, format string, sep rune, all bool) error {
	found, err := st.FindingRefs(ctx, export.Filter(all))
	if err != nil {
		return err
	}
	decisions, err := st.DecisionsOf(ctx, found)
	if err != nil {
		return err
	}
	return export.Findings(w, format, sep, found, decisions)
}
