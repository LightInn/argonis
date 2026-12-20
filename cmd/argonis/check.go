package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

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

const checkUsage = `argonis check [dossier] [options]
argonis check --image app.tar [options]

Analyse un dossier de projet (lockfiles) ou une image enregistrée par « docker save »,
sans serveur ni base, et échoue (code 3) si une faille pertinente dépasse le seuil.

Options :
`

type checkFlags struct {
	opts    check.Options
	format  string
	output  string
	all     bool
	image   string
	minFlag string
}

// parseCheck lit les options ; le dossier peut se trouver avant, entre ou après elles.
func parseCheck(args []string, stderr io.Writer) (checkFlags, error) {
	var c checkFlags
	fs := flag.NewFlagSet("argonis check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { _, _ = fmt.Fprint(stderr, checkUsage); fs.PrintDefaults() }
	fs.StringVar(&c.image, "image", "", "archive d'image à analyser (docker save app:tag -o app.tar)")
	fs.StringVar(&c.minFlag, "min", "", "seuil de priorité : urgent, haute ou moyenne (par défaut moyenne, ou toute priorité avec --kev)")
	fs.BoolVar(&c.opts.Exposed, "exposed", false, "le projet déployé est joignable d'Internet (+10 de priorité)")
	fs.BoolVar(&c.opts.KEVOnly, "kev", false, "n'échouer que sur les failles exploitées en vrai (catalogue KEV de la CISA)")
	fs.StringVar(&c.format, "format", check.FormatText, "sortie : text, json ou sarif")
	fs.StringVar(&c.output, "output", "", "écrire la sortie dans ce fichier plutôt que sur la sortie standard")
	fs.StringVar(&c.opts.Name, "name", "", "nom du projet affiché (par défaut : le dossier ou l'archive)")
	fs.BoolVar(&c.all, "all", false, "lister aussi le bruit (json, sarif)")
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			return c, err
		}
		if fs.NArg() == 0 {
			break
		}
		rest = append(rest, fs.Arg(0))
		args = fs.Args()[1:]
	}
	err := c.resolve(rest)
	return c, err
}

// resolve vérifie les options et en déduit la cible et le seuil.
func (c *checkFlags) resolve(rest []string) error {
	if err := c.resolveTarget(rest); err != nil {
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
	case check.FormatText, check.FormatJSON, check.FormatSARIF:
		return nil
	}
	return fmt.Errorf("--format %q : text, json ou sarif", c.format)
}

// resolveTarget : un dossier (par défaut le dossier courant) ou une archive d'image.
func (c *checkFlags) resolveTarget(rest []string) error {
	switch {
	case len(rest) > 1:
		return fmt.Errorf("un seul dossier à analyser (reçu : %s)", strings.Join(rest, " "))
	case c.image != "" && len(rest) > 0:
		return errors.New("--image ou un dossier, pas les deux")
	case c.image != "":
		c.opts.Kind, c.opts.Path = check.KindImage, c.image
	case len(rest) == 1:
		c.opts.Kind, c.opts.Path = check.KindDir, rest[0]
	default:
		c.opts.Kind, c.opts.Path = check.KindDir, "."
	}
	st, err := os.Stat(c.opts.Path)
	switch {
	case err != nil:
		return err
	case c.opts.Kind == check.KindDir && !st.IsDir():
		return fmt.Errorf("%s n'est pas un dossier (une image s'analyse avec --image)", c.opts.Path)
	case c.opts.Kind == check.KindImage && st.IsDir():
		return fmt.Errorf("%s est un dossier : --image attend l'archive de docker save", c.opts.Path)
	}
	return nil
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

// checkWith analyse, écrit le résultat et rend errAboveThreshold si le seuil est dépassé.
func checkWith(ctx context.Context, c checkFlags, src check.Sources, stdout io.Writer) (err error) {
	check.Version = version
	res, err := check.Run(ctx, c.opts, src)
	if err != nil {
		return err
	}
	out := stdout
	if c.output != "" {
		f, err := os.Create(c.output)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, f.Close()) }()
		out = f
	}
	if err := check.Write(out, res, c.format, c.all); err != nil {
		return err
	}
	// Rapport écrit dans un fichier : le journal de la CI garde le résumé lisible.
	if c.output != "" && c.format != check.FormatText {
		if err := check.Write(stdout, res, check.FormatText, false); err != nil {
			return err
		}
	}
	if res.Failed() {
		return errAboveThreshold
	}
	return nil
}
