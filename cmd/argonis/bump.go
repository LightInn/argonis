package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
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

// runBump : argonis bump check|apply <dépôt>
func runBump(ctx context.Context, args []string) error {
	if len(args) == 0 || (args[0] != "check" && args[0] != "apply") {
		return errors.New("usage : argonis bump check|apply <dépôt> [--types patch,minor] [--pr]")
	}
	mode := args[0]
	fs := flag.NewFlagSet("bump "+mode, flag.ContinueOnError)
	types := fs.String("types", "patch,minor,other", "types de mise à jour à appliquer (major, minor, patch, other)")
	pr := fs.Bool("pr", false, "ouvre une demande de fusion GitHub (jeton ARGONIS_GITHUB_TOKEN)")
	base := fs.String("base", "", "branche cible de la demande de fusion")
	notes := fs.Bool("notes", false, "affiche les notes de version")
	if err := fs.Parse(reorder(args[1:])); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("indiquez le dépôt (dossier local)")
	}
	dir := repoDir(fs.Arg(0))
	deps, err := bump.ScanDir(dir, "")
	if err != nil {
		return err
	}
	tok := githubToken()
	checker := bump.NewChecker(tok)
	checker.Keychain = authn.NewMultiKeychain(bump.RegistriesKeychain(bump.RegistriesFiles...), authn.DefaultKeychain)
	ups, failed := collectUpdates(ctx, checker, deps)
	slices.SortFunc(ups, func(a, b bump.Update) int {
		return strings.Compare(a.Type+a.File+a.Name, b.Type+b.File+b.Name)
	})
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "TYPE\tCOMPOSANT\tVERSION\tDISPONIBLE\tFICHIER\n")
	for _, u := range ups {
		fl := ""
		if u.Floating {
			fl = " (à épingler)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s%s\t%s:%d\n", u.Type, u.Name, u.Current, u.Latest, fl, u.File, u.Line)
	}
	tw.Flush()
	if *notes {
		for _, u := range ups {
			if u.Notes != "" {
				fmt.Printf("\n=== %s %s → %s ===\n%s\n", u.Name, u.Current, u.Latest, u.Notes)
			}
		}
	}
	fmt.Printf("\n%d composant(s) repéré(s), %d mise(s) à jour disponible(s)", len(deps), len(ups))
	if failed > 0 {
		fmt.Printf(", %d vérification(s) en échec", failed)
	}
	fmt.Println()
	if mode == "check" {
		return nil
	}

	allowed := strings.Split(*types, ",")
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
	applied, skipped, err := bump.Rewrite(dir, todo)
	if err != nil {
		return err
	}
	for _, u := range skipped {
		fmt.Printf("ignoré (ligne modifiée) : %s %s:%d\n", u.Name, u.File, u.Line)
	}
	fmt.Printf("%d fichier(s) mis à jour.\n", len(applied))
	if *pr && len(applied) > 0 {
		if tok == "" {
			return errors.New("ARGONIS_GITHUB_TOKEN est nécessaire pour ouvrir une demande de fusion")
		}
		url, err := bump.OpenPR(ctx, dir, applied, bump.PROptions{Base: *base, Token: tok})
		if err != nil {
			return err
		}
		fmt.Println("Demande de fusion :", url)
	}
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
func repoDir(arg string) string {
	if st, err := os.Stat(arg); err == nil && st.IsDir() {
		return arg
	}
	loadEnvFile("/etc/argonis/collector.env")
	cfg, err := config.FromEnv()
	if err != nil {
		return arg
	}
	// Les dépôts ajoutés depuis le dashboard, l'application desktop ou le MCP sont dans les
	// réglages de la base, pas dans l'environnement.
	if st, err := store.Open(cfg.DBPath); err == nil {
		defer st.Close()
		if stored, err := settings.Load(context.Background(), st); err == nil {
			if eff, err := settings.Effective(cfg, stored); err == nil {
				cfg = eff
			}
		}
	}
	return repoDirIn(arg, cfg)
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
