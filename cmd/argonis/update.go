package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/update"
)

const updateUsage = `Usage :
  sudo argonis update               installe la dernière version et redémarre les services
  argonis update --check            dit si une version plus récente existe, sans rien installer
  sudo argonis update --version v0.3.0   installe cette version précise
  sudo argonis update --force       réinstalle même si la version est déjà la dernière

Le dépôt est public : aucun jeton n'est nécessaire. ARGONIS_GITHUB_TOKEN
(facultatif, dans /etc/argonis/collector.env) relève la limite de l'API GitHub.
`

func githubToken() string {
	if t := strings.TrimSpace(os.Getenv("ARGONIS_GITHUB_TOKEN")); t != "" {
		return t
	}
	return strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
}

// newUpdater renvoie le client de mise à jour, configuré par l'environnement.
func newUpdater() *update.Client { return update.New(githubToken()) }

// CheckUpdate interroge GitHub et mémorise la dernière version dans la base.
func checkUpdate(ctx context.Context, st *store.Store) (string, error) {
	up := newUpdater()
	rel, err := up.Find(ctx, "latest")
	if err != nil {
		return "", err
	}
	if st != nil {
		_ = st.SetMeta(ctx, store.MetaUpdateLatest, rel.Tag)
		_ = st.SetMeta(ctx, store.MetaUpdateCheckedAt, time.Now().UTC().Format(time.RFC3339))
		if recent, err := up.Recent(ctx, 8); err == nil {
			if b, err := json.Marshal(recent); err == nil {
				_ = st.SetMeta(ctx, store.MetaUpdateChangelog, string(b))
			}
		}
	}
	return rel.Tag, nil
}

// updateOutcome dit si l'installation doit se poursuivre et, sinon, l'état final à écrire :
// le dashboard a posé « en cours » avant de lancer la commande, qui doit toujours le résoudre.
func updateOutcome(newer, force bool, explicitTag string, euid int, current string) (proceed bool, state, msg string) {
	if !newer && !force && explicitTag == "" {
		return false, "ok", "Argonis " + current + " est déjà à jour."
	}
	if euid != 0 {
		return false, "error", "à lancer en root : sudo argonis update"
	}
	return true, "", ""
}

func runUpdate(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, updateUsage) }
	check := fs.Bool("check", false, "vérifier seulement")
	tag := fs.String("version", "", "version précise")
	force := fs.Bool("force", false, "réinstaller même si à jour")
	if err := fs.Parse(args); err != nil {
		return err
	}
	loadEnvFile("/etc/argonis/argonis.env")
	loadEnvFile("/etc/argonis/collector.env")
	loadEnvFile("/etc/argonis/secondary.env")

	var st *store.Store
	if cfg, err := config.FromEnv(); err != nil {
		fmt.Fprintln(os.Stderr, "attention : configuration illisible, l'état de la mise à jour ne sera pas écrit :", err)
	} else if _, serr := os.Stat(cfg.DBPath); serr != nil {
		fmt.Fprintln(os.Stderr, "attention : base introuvable, l'état de la mise à jour ne sera pas écrit :", serr)
	} else if s, oerr := store.Open(cfg.DBPath); oerr != nil {
		fmt.Fprintln(os.Stderr, "attention : base illisible, l'état de la mise à jour ne sera pas écrit :", oerr)
	} else {
		st = s
		defer st.Close()
	}
	state := func(s, msg string) {
		if st != nil && s == "running" {
			_ = st.StartUpdate(context.WithoutCancel(ctx), msg)
		} else if st != nil {
			_ = st.SetMeta(context.WithoutCancel(ctx), store.MetaUpdateState, s)
			_ = st.SetMeta(context.WithoutCancel(ctx), store.MetaUpdateMessage, msg)
		}
	}

	c := newUpdater()
	rel, err := c.Find(ctx, *tag)
	if err != nil {
		state("error", err.Error())
		return err
	}
	if st != nil && *tag == "" {
		_ = st.SetMeta(ctx, store.MetaUpdateLatest, rel.Tag)
		_ = st.SetMeta(ctx, store.MetaUpdateCheckedAt, time.Now().UTC().Format(time.RFC3339))
	}
	newer := update.Newer(version, rel.Tag)
	if *check {
		if newer {
			fmt.Printf("Version %s disponible (installée : %s). Lancez : sudo argonis update\n", rel.Tag, version)
		} else {
			fmt.Printf("Argonis %s est à jour.\n", version)
		}
		return nil
	}
	proceed, outState, outMsg := updateOutcome(newer, *force, *tag, os.Geteuid(), version)
	if !proceed {
		state(outState, outMsg)
		if outState == "error" {
			return errors.New(outMsg)
		}
		fmt.Println(outMsg)
		// Binaire à jour, mais un service peut encore tourner sur l'ancien : une mise à jour
		// dont le redémarrage a échoué. Le redémarrer termine la mise à jour.
		if stale := staleUnits(ctx, machineUnits()); len(stale) > 0 {
			fmt.Printf("Mais %s tourne encore sur l'ancienne version.\n", strings.Join(stale, ", "))
			if os.Geteuid() != 0 {
				return errors.New("redémarrage nécessaire : sudo argonis restart")
			}
			return restartUnits(ctx, stale)
		}
		return nil
	}

	state("running", "téléchargement de "+rel.Tag)
	fail := func(err error) error { state("error", err.Error()); return err }
	fmt.Printf("Téléchargement d'Argonis %s…\n", rel.Tag)
	dir, err := os.MkdirTemp("", "argonis-update-")
	if err != nil {
		return fail(err)
	}
	defer os.RemoveAll(dir)
	// Un téléchargement qui n'avance plus ne doit pas laisser l'écran sur « en cours ».
	dctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	bin, err := c.Download(dctx, rel, dir)
	if err != nil {
		return fail(err)
	}
	// Garde-fou : le nouveau binaire doit démarrer et annoncer la bonne version.
	out, err := exec.CommandContext(ctx, bin, "version").Output()
	if err != nil || strings.TrimSpace(string(out)) != rel.Tag {
		return fail(fmt.Errorf("le binaire téléchargé ne répond pas comme attendu (version %q)", strings.TrimSpace(string(out))))
	}
	target, err := os.Executable()
	if err != nil {
		return fail(err)
	}
	if target, err = filepath.EvalSymlinks(target); err != nil {
		return fail(err)
	}
	if err := update.Install(bin, target); err != nil {
		return fail(err)
	}
	fmt.Printf("Binaire remplacé (%s). Redémarrage des services…\n", target)
	state("ok", "installé : "+rel.Tag)

	// Le nouveau binaire réécrit les unités systemd si besoin, garde la configuration
	// et redémarre les services de cette machine.
	cmd := exec.CommandContext(ctx, target, "setup", "--yes")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fail(fmt.Errorf("binaire installé mais redémarrage en échec: %w", err))
	}
	fmt.Printf("Argonis %s installé.\n", rel.Tag)
	return nil
}

// startUpdate lance `argonis update` dans une unité systemd temporaire : le service du
// collecteur est redémarré pendant la mise à jour et ne doit pas emporter le processus
// qui la mène (ni être limité par son bac à sable, qui interdit d'écrire dans /usr).
func startUpdate(ctx context.Context) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	out, err := exec.CommandContext(ctx, "systemd-run", "--collect", "--quiet", "--unit=argonis-update",
		"--description=Mise à jour d'Argonis", exe, "update").CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemd-run: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
