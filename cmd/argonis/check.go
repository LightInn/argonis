package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/LightInn/argonis/internal/check"
	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/store"
)

// exitCodeError : une commande qui se termine sans erreur mais avec un code de sortie à elle
// (argonis check : une faille dépasse le seuil). run le rend tel quel, sans journal d'erreur.
type exitCodeError int

func (e exitCodeError) Error() string { return fmt.Sprintf("code de sortie %d", int(e)) }

// errAboveThreshold : `argonis check` a trouvé une faille au-dessus du seuil (code 3). Distinct
// de 1 (option invalide, analyse impossible), pour qu'une CI sache pourquoi elle échoue.
const errAboveThreshold exitCodeError = 3

// checkName : le nom de la commande dans la table de main.go.
const checkName = "check"

const checkUsage = `argonis check [dossier...] [options]
argonis check --image app.tar [options]

Analyse un dossier de projet (lockfiles) ou une image enregistrée par « docker save »,
sans serveur ni base, et échoue (code 3) si une faille pertinente dépasse le seuil et
appelle un geste (version corrigée installable) ou est exploitée en vrai. Code 1 : option
invalide, aucun paquet trouvé, ou analyse incomplète (source injoignable).

Plusieurs dossiers (argonis check apps/*/) : chaque projet d'un même dépôt a son verdict,
ses exceptions et son nom ; la commande échoue si l'un d'eux échoue.

Exceptions : fichier .argonis-ignore à la racine du dossier analysé (ou du dossier courant
pour une image), une par ligne : identifiant, expiration facultative AAAA-MM-JJ, raison.

Dépôt déjà endetté : --write-baseline .argonis-baseline.json écrit les failles connues (à
commiter), puis --baseline .argonis-baseline.json n'échoue que sur les nouvelles.

Options :
`

type checkFlags struct {
	opts       check.Options
	format     string
	output     string
	all        bool
	image      string
	minFlag    string
	ignores    []check.Ignore
	ignoreFile string
	paths      []string                  // dossiers analysés, un projet chacun (opts.Path : le premier)
	ignoresBy  map[string][]check.Ignore // exceptions de chaque dossier
	baseline   string                    // --baseline : référence lue
	writeBase  string                    // --write-baseline : référence à écrire
}

// parseCheck lit les options ; le dossier peut se trouver avant, entre ou après elles.
func parseCheck(args []string, stderr io.Writer) (checkFlags, error) {
	var c checkFlags
	fset := flag.NewFlagSet("argonis check", flag.ContinueOnError)
	fset.SetOutput(stderr)
	fset.Usage = func() { _, _ = fmt.Fprint(stderr, checkUsage); fset.PrintDefaults() }
	fset.StringVar(&c.image, "image", "", "archive d'image à analyser (docker save app:tag -o app.tar)")
	fset.StringVar(&c.minFlag, "min", "", "seuil de priorité : urgent, haute ou moyenne (par défaut moyenne, ou toute priorité avec --kev)")
	fset.BoolVar(&c.opts.Exposed, "exposed", false, "le projet déployé est joignable d'Internet (+10 de priorité)")
	fset.BoolVar(&c.opts.KEVOnly, "kev", false, "n'échouer que sur les failles exploitées en vrai (catalogue KEV de la CISA)")
	fset.StringVar(&c.format, "format", check.FormatText, "sortie : "+check.Formats+" (rapport Code Quality de GitLab)")
	fset.StringVar(&c.output, "output", "", "écrire la sortie dans ce fichier plutôt que sur la sortie standard")
	fset.StringVar(&c.opts.Name, "name", "", "nom du projet affiché (par défaut : le dossier ou l'archive)")
	fset.BoolVar(&c.all, "all", false, "lister aussi le bruit (json, sarif)")
	fset.BoolVar(&c.opts.Strict, "strict", false, "échouer aussi sur les failles sans correctif publié (ni geste possible)")
	fset.BoolVar(&c.opts.AllowEmpty, "allow-empty", false, "accepter une analyse qui ne trouve aucun paquet")
	fset.Func("ignore", "écarter ces failles du verdict (GHSA-…,CVE-…), sans les cacher ; répétable", func(v string) error {
		c.ignores = append(c.ignores, check.CLIIgnores(v)...)
		return nil
	})
	fset.StringVar(&c.ignoreFile, "ignore-file", "", "fichier d'exceptions (par défaut : "+check.IgnoreFile+" du dossier analysé, s'il existe)")
	fset.StringVar(&c.baseline, "baseline", "", "n'échouer que sur les failles absentes de ce fichier de référence")
	fset.StringVar(&c.writeBase, "write-baseline", "", "écrire dans ce fichier les failles pertinentes trouvées, désormais connues (la commande réussit)")
	var rest []string
	for {
		if err := fset.Parse(args); err != nil {
			return c, err
		}
		if fset.NArg() == 0 {
			break
		}
		rest = append(rest, fset.Arg(0))
		args = fset.Args()[1:]
	}
	err := c.resolve(rest)
	return c, err
}

// resolve vérifie les options et en déduit la cible, le seuil et les exceptions.
func (c *checkFlags) resolve(rest []string) error {
	if err := c.resolveTarget(rest); err != nil {
		return err
	}
	c.ignoresBy = map[string][]check.Ignore{}
	for _, p := range c.paths {
		ig, err := c.ignoresFor(p)
		if err != nil {
			return err
		}
		c.ignoresBy[p] = ig
	}
	c.opts.Ignores = c.ignoresBy[c.opts.Path]
	if err := c.resolveBaseline(); err != nil {
		return err
	}
	switch c.minFlag {
	case store.PriorityUrgent, store.PriorityHigh, store.PriorityMedium:
		c.opts.Min = c.minFlag
	case "":
		if !c.opts.KEVOnly {
			c.opts.Min = store.PriorityMedium
		}
	default:
		return fmt.Errorf("--min %q : urgent, haute ou moyenne", c.minFlag)
	}
	switch c.format {
	case check.FormatText, check.FormatJSON, check.FormatSARIF, check.FormatCodeQuality:
		return nil
	}
	return fmt.Errorf("--format %q : %s", c.format, check.Formats)
}

// resolveBaseline lit la référence de --baseline ; --write-baseline l'écrira après l'analyse.
func (c *checkFlags) resolveBaseline() error {
	switch {
	case c.baseline != "" && c.writeBase != "":
		return errors.New("--baseline ou --write-baseline, pas les deux : la référence se lit ou s'écrit")
	case c.baseline == "":
		return nil
	}
	bl, err := check.ReadBaseline(c.baseline)
	c.opts.Baseline = bl
	return err
}

// resolveTarget : des dossiers (par défaut le dossier courant) ou une archive d'image.
func (c *checkFlags) resolveTarget(rest []string) error {
	switch {
	case c.image != "" && len(rest) > 0:
		return errors.New("--image ou un dossier, pas les deux")
	case len(rest) > 1 && c.opts.Name != "":
		return errors.New("--name nomme un seul projet : chaque dossier prend son nom")
	case c.image != "":
		c.opts.Kind, c.paths = check.KindImage, []string{c.image}
	case len(rest) > 0:
		c.opts.Kind, c.paths = check.KindDir, slices.Compact(rest)
	default:
		c.opts.Kind, c.paths = check.KindDir, []string{"."}
	}
	c.opts.Path = c.paths[0]
	for _, p := range c.paths {
		st, err := os.Stat(p)
		switch {
		case err != nil:
			return err
		case c.opts.Kind == check.KindDir && !st.IsDir():
			return fmt.Errorf("%s n'est pas un dossier (une image s'analyse avec --image)", p)
		case c.opts.Kind == check.KindImage && st.IsDir():
			return fmt.Errorf("%s est un dossier : --image attend l'archive de docker save", p)
		}
	}
	return nil
}

// ignoresFor lit le fichier d'exceptions d'un projet : celui donné doit exister, celui par
// défaut (à la racine du dossier analysé) est facultatif.
func (c *checkFlags) ignoresFor(target string) ([]check.Ignore, error) {
	path, explicit := c.ignoreFile, c.ignoreFile != ""
	if !explicit {
		path = check.IgnoreFile
		if c.opts.Kind == check.KindDir {
			path = filepath.Join(target, check.IgnoreFile)
		}
	}
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) && !explicit {
		return c.ignores, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // lecture seule
	fromFile, err := check.ParseIgnores(f, path)
	if err != nil {
		return nil, err
	}
	return slices.Concat(fromFile, c.ignores), nil
}

// projects : les options de chaque projet analysé (un seul : opts telles quelles).
func (c *checkFlags) projects() []check.Options {
	if len(c.paths) <= 1 {
		return []check.Options{c.opts}
	}
	out := make([]check.Options, len(c.paths))
	for i, p := range c.paths {
		out[i] = c.opts
		out[i].Path, out[i].Ignores = p, c.ignoresBy[p]
	}
	return out
}

// runCheck : `argonis check`.
func runCheck(ctx context.Context, args []string) error {
	c, err := parseCheck(args, os.Stderr)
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
	if os.Getenv("ARGONIS_DEBUG") == "" {
		// Le journal d'une CI garde le rapport : seuls les avertissements y passent.
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
	}
	src := check.Sources{OSV: osv.NewClient(cfg.OSVURL), Intel: intelClient(cfg), KEV: cfg.KEVURL != sourceOff, EPSS: cfg.EPSSURL != sourceOff}
	if c.opts.KEVOnly && !src.KEV {
		return errors.New("--kev demande le catalogue KEV, désactivé par ARGONIS_KEV_URL=off")
	}
	return checkWith(ctx, c, src, os.Stdout)
}

// checkWith analyse chaque projet, écrit les résultats et rend errAboveThreshold si l'un
// dépasse le seuil. Un projet qui ne peut pas être analysé n'empêche pas les autres : son
// erreur est rendue après eux (code 1, sauf si un autre projet dépasse le seuil).
func checkWith(ctx context.Context, c checkFlags, src check.Sources, stdout io.Writer) (err error) {
	check.Version = version
	projects := c.projects()
	var results []*check.Result
	var errs []error
	for _, o := range projects {
		res, err := check.Run(ctx, o, src)
		if err != nil && len(projects) == 1 {
			return err
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s : %w", o.Path, err))
			continue
		}
		results = append(results, res)
	}
	if len(results) == 0 {
		return errors.Join(errs...)
	}
	if c.writeBase != "" {
		if err := writeBaseline(c.writeBase, results); err != nil {
			return err
		}
	}
	failed := slices.ContainsFunc(results, (*check.Result).Failed)
	if err := c.write(results, stdout); err != nil {
		return err
	}
	for _, e := range errs {
		_, _ = fmt.Fprintln(os.Stderr, "argonis check :", e)
	}
	switch {
	case failed:
		return errAboveThreshold
	case len(errs) > 0:
		return errors.Join(errs...)
	}
	return nil
}

// writeBaseline écrit la référence des résultats, puis refait leur verdict avec elle : la
// sortie dit ce qui est désormais connu, et la commande réussit.
func writeBaseline(path string, results []*check.Result) (err error) {
	bl := check.NewBaseline(results, time.Now())
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := errors.Join(bl.Write(f), f.Close()); err != nil {
		return err
	}
	bl.Source = path
	for _, r := range results {
		r.Rebase(bl)
	}
	_, _ = fmt.Fprintf(os.Stderr, "argonis check : référence écrite dans %s (%d failles connues).\n", path, len(bl.Findings))
	return nil
}

// write écrit les résultats, dans le fichier demandé ou sur la sortie standard.
func (c *checkFlags) write(results []*check.Result, stdout io.Writer) (err error) {
	out := stdout
	if c.output != "" {
		f, err := os.Create(c.output)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, f.Close()) }()
		out = f
	}
	if err := check.WriteAll(out, results, c.format, c.all); err != nil {
		return err
	}
	// Rapport écrit dans un fichier : le journal de la CI garde le résumé lisible.
	if c.output != "" && c.format != check.FormatText {
		return check.WriteAll(stdout, results, check.FormatText, false)
	}
	return nil
}
