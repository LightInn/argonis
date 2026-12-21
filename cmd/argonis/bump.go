package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"text/tabwriter"

	"github.com/LightInn/argonis/internal/bump"
	"github.com/LightInn/argonis/internal/collector"
	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"

	"github.com/google/go-containerregistry/pkg/authn"
)

// bumpOpts : les options de argonis bump.
type bumpOpts struct {
	mode, dir, types, base string
	pr, notes              bool
}

func parseBumpArgs(ctx context.Context, args []string) (bumpOpts, error) {
	if len(args) == 0 || (args[0] != "check" && args[0] != "apply") {
		return bumpOpts{}, errors.New("usage : argonis bump check|apply <dépôt> [--types patch,minor] [--pr]")
	}
	fs := flag.NewFlagSet("bump "+args[0], flag.ContinueOnError)
	types := fs.String("types", "patch,minor,other", "types de mise à jour à appliquer (major, minor, patch, other)")
	pr := fs.Bool("pr", false, "ouvre une demande de fusion GitHub (jeton ARGONIS_GITHUB_TOKEN)")
	base := fs.String("base", "", "branche cible de la demande de fusion")
	notes := fs.Bool("notes", false, "affiche les notes de version")
	if err := fs.Parse(reorder(args[1:])); err != nil {
		return bumpOpts{}, err
	}
	if fs.NArg() != 1 {
		return bumpOpts{}, errors.New("indiquez le dépôt (dossier local)")
	}
	return bumpOpts{mode: args[0], dir: repoDir(ctx, fs.Arg(0)), types: *types, base: *base, pr: *pr, notes: *notes}, nil
}

// runBump : argonis bump check|apply <dépôt>.
func runBump(ctx context.Context, args []string) error {
	o, err := parseBumpArgs(ctx, args)
	if err != nil {
		return err
	}
	deps, err := bump.ScanDir(o.dir, "")
	if err != nil {
		return err
	}
	checker := bump.NewChecker(githubToken())
	checker.Keychain = authn.NewMultiKeychain(bump.RegistriesKeychain(bump.RegistriesFiles...), authn.DefaultKeychain)
	ups, failed := collectUpdates(ctx, checker, deps)
	slices.SortFunc(ups, func(a, b bump.Update) int {
		return strings.Compare(a.Type+a.File+a.Name, b.Type+b.File+b.Name)
	})
	if err := printUpdates(os.Stdout, ups); err != nil {
		return err
	}
	if o.notes {
		printNotes(ups)
	}
	fmt.Printf("\n%s, %s", count(len(deps), "composant repéré", "composants repérés"), count(len(ups), "mise à jour disponible", "mises à jour disponibles"))
	if failed > 0 {
		fmt.Printf(", %s en échec", count(failed, "vérification", "vérifications"))
	}
	fmt.Println()
	if o.mode == "check" {
		return nil
	}
	return applyUpdates(ctx, o, ups)
}

// printUpdates affiche le tableau des mises à jour disponibles.
func printUpdates(w io.Writer, ups []bump.Update) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "TYPE\tCOMPOSANT\tVERSION\tDISPONIBLE\tFICHIER"); err != nil {
		return err
	}
	for _, u := range ups {
		fl := ""
		if u.Floating {
			fl = " (à épingler)"
		}
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s%s\t%s:%d\n", u.Type, u.Name, u.Current, u.Latest, fl, u.File, u.Line); err != nil {
			return err
		}
	}
	return tw.Flush()
}

// printNotes affiche les notes de version de chaque mise à jour qui en a.
func printNotes(ups []bump.Update) {
	for _, u := range ups {
		if u.Notes != "" {
			fmt.Printf("\n=== %s %s → %s ===\n%s\n", u.Name, u.Current, u.Latest, u.Notes)
		}
	}
}

// applyUpdates réécrit les fichiers pour les types demandés et, avec --pr, ouvre la
// demande de fusion.
func applyUpdates(ctx context.Context, o bumpOpts, ups []bump.Update) error {
	allowed := strings.Split(o.types, ",")
	var todo []bump.Update
	for _, u := range ups {
		if slices.Contains(allowed, u.Type) {
			todo = append(todo, u)
		}
	}
	if len(todo) == 0 {
		fmt.Println("Rien à appliquer pour les types demandés.")
		return nil
	}
	applied, skipped, err := bump.Rewrite(o.dir, todo)
	if err != nil {
		return err
	}
	for _, u := range skipped {
		fmt.Printf("ignoré (ligne modifiée) : %s %s:%d\n", u.Name, u.File, u.Line)
	}
	fmt.Printf("%s à jour.\n", count(len(applied), "fichier mis", "fichiers mis"))
	if !o.pr || len(applied) == 0 {
		return nil
	}
	tok := githubToken()
	if tok == "" {
		return errors.New("ARGONIS_GITHUB_TOKEN est nécessaire pour ouvrir une demande de fusion")
	}
	url, err := bump.OpenPR(ctx, o.dir, applied, bump.PROptions{Base: o.base, Token: tok})
	if err != nil {
		return err
	}
	fmt.Println("Demande de fusion :", url)
	return nil
}

// reorder place les options avant l'argument positionnel (le dépôt peut venir en premier).
func reorder(args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && (a == "--types" || a == "-types" || a == "--base" || a == "-base") && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

func collectUpdates(ctx context.Context, c *bump.Checker, deps []bump.Dep) ([]bump.Update, int) {
	type key struct{ kind, name, registry, current string }
	cache := map[key]*bump.Update{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	failed := 0
	for _, d := range deps {
		k := key{d.Kind, d.Name, d.Registry, d.Current}
		mu.Lock()
		_, seen := cache[k]
		cache[k] = nil
		mu.Unlock()
		if seen {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			u, err := c.Check(ctx, bump.Dep{Kind: k.kind, Name: k.name, Registry: k.registry, Current: k.current})
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failed++
				fmt.Fprintf(os.Stderr, "échec %s : %v\n", k.name, err)
				return
			}
			cache[k] = u
		}()
	}
	wg.Wait()
	var out []bump.Update
	for _, d := range deps {
		if u := cache[key{d.Kind, d.Name, d.Registry, d.Current}]; u != nil {
			up := *u
			up.Dep = d
			out = append(out, up)
		}
	}
	return out, failed
}

// repoDir : un dossier, ou le nom d'un dépôt de ARGONIS_BUMP_REPOS (celui que donnent les
// actions du dashboard) : son chemin local, ou le clone tenu par le collecteur.
func repoDir(ctx context.Context, arg string) string {
	if st, err := os.Stat(arg); err == nil && st.IsDir() {
		return arg
	}
	loadEnvFile(envCollector)
	cfg, err := config.FromEnv()
	if err != nil {
		return arg
	}
	return repoDirIn(arg, storedConfig(ctx, cfg))
}

// storedConfig ajoute à cfg les réglages de la base : les dépôts ajoutés depuis le
// dashboard, l'application desktop ou le MCP y sont, pas dans l'environnement. Sans base
// lisible, cfg est rendu tel quel.
func storedConfig(ctx context.Context, cfg config.Config) config.Config {
	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		return cfg
	}
	stored, err := settings.Load(ctx, st)
	if err = errors.Join(err, st.Close()); err != nil {
		return cfg
	}
	if eff, err := settings.Effective(cfg, stored); err == nil {
		return eff
	}
	return cfg
}

// repoDirIn : le dossier du dépôt « arg » parmi ceux de la configuration. Un dépôt d'un
// groupe github:org/* n'est pas listé : on retrouve son clone par son nom.
func repoDirIn(arg string, cfg config.Config) string {
	repos, err := collector.ParseBumpRepos(cfg.BumpRepos)
	if err != nil {
		return arg
	}
	for _, r := range repos {
		if r.Name != arg {
			continue
		}
		if r.Path != "" {
			return r.Path
		}
		return filepath.Join(cfg.BumpDir, collector.SafeName(r.Name))
	}
	if clone := filepath.Join(cfg.BumpDir, collector.SafeName(arg)); isDir(clone) {
		return clone
	}
	return arg
}

func isDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

// count écrit « 1 destination », « 2 destinations » : jamais « destination(s) ».
func count(n int, one, many string) string {
	if n > 1 {
		return fmt.Sprintf("%d %s", n, many)
	}
	return fmt.Sprintf("%d %s", n, one)
}
