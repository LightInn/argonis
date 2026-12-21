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

// releasesFetched : les dernières releases lues à chaque vérification (serveur et desktop) ;
// changelogShown : celles que garde le journal des changements de Réglages › Version d'Argonis.
const (
	releasesFetched = 30
	changelogShown  = 8
)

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
		if recent, err := up.Recent(ctx, releasesFetched); err == nil {
			b, _ := json.Marshal(recent[:min(len(recent), changelogShown)]) // types sûrs : aucune erreur possible
			_ = st.SetMeta(ctx, store.MetaUpdateChangelog, string(b))
			// Les versions du serveur et ce qu'elles apportent : le geste « Argonis en retard »
			// compte et résume celles qui manquent à chaque machine.
			_ = st.SetArgonisReleases(ctx, update.Releases(recent), len(recent) < releasesFetched)
		} else if p := update.Releases([]update.Note{{Tag: rel.Tag, Date: rel.Date, Notes: rel.Notes}}); len(p) == 1 {
			// La liste n'a pas pu être relue : la dernière y entre quand même, avec sa date.
			_ = st.NoteArgonisRelease(ctx, p[0])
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

// updateOpts : les options de argonis update.
type updateOpts struct {
	check, force bool
	tag          string
}

func parseUpdateArgs(args []string) (updateOpts, error) {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, updateUsage) }
	check := fs.Bool("check", false, "vérifier seulement")
	tag := fs.String("version", "", "version précise")
	force := fs.Bool("force", false, "réinstaller même si à jour")
	err := fs.Parse(args)
	return updateOpts{check: *check, force: *force, tag: *tag}, err
}

// updateReport écrit l'état de la mise à jour dans la base, que le dashboard affiche ;
// sans base (st nil), il n'écrit rien.
type updateReport struct{ st *store.Store }

func (r updateReport) set(ctx context.Context, state, msg string) {
	if r.st == nil {
		return
	}
	ctx = context.WithoutCancel(ctx) // l'état final doit être écrit même après une interruption
	if state == "running" {
		_ = r.st.StartUpdate(ctx, msg)
		return
	}
	_ = r.st.SetMeta(ctx, store.MetaUpdateState, state)
	_ = r.st.SetMeta(ctx, store.MetaUpdateMessage, msg)
}

// fail écrit l'échec et le renvoie.
func (r updateReport) fail(ctx context.Context, err error) error {
	r.set(ctx, "error", err.Error())
	return err
}

// openUpdateStore ouvre la base pour y écrire l'état de la mise à jour ; une base absente ou
// illisible n'empêche pas la mise à jour (st nil).
func openUpdateStore(ctx context.Context) *store.Store {
	cfg, err := config.FromEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, "attention : configuration illisible, l'état de la mise à jour ne sera pas écrit :", err)
		return nil
	}
	if _, err := os.Stat(cfg.DBPath); err != nil {
		fmt.Fprintln(os.Stderr, "attention : base introuvable, l'état de la mise à jour ne sera pas écrit :", err)
		return nil
	}
	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "attention : base illisible, l'état de la mise à jour ne sera pas écrit :", err)
		return nil
	}
	return st
}

func runUpdate(ctx context.Context, args []string) (err error) {
	o, err := parseUpdateArgs(args)
	if err != nil {
		return err
	}
	loadEnvFile(envMain)
	loadEnvFile(envCollector)
	loadEnvFile(envSecondary)
	rep := updateReport{st: openUpdateStore(ctx)}
	if rep.st != nil {
		defer func() { err = errors.Join(err, rep.st.Close()) }()
	}
	c := newUpdater()
	rel, err := c.Find(ctx, o.tag)
	if err != nil {
		return rep.fail(ctx, err)
	}
	if rep.st != nil && o.tag == "" {
		_ = rep.st.SetMeta(ctx, store.MetaUpdateLatest, rel.Tag)
		_ = rep.st.SetMeta(ctx, store.MetaUpdateCheckedAt, time.Now().UTC().Format(time.RFC3339))
	}
	newer := update.Newer(version, rel.Tag)
	if o.check {
		printUpdateCheck(newer, rel.Tag)
		return nil
	}
	proceed, outState, outMsg := updateOutcome(newer, o.force, o.tag, os.Geteuid(), version)
	if !proceed {
		rep.set(ctx, outState, outMsg)
		if outState == "error" {
			return errors.New(outMsg)
		}
		fmt.Println(outMsg)
		return restartStale(ctx)
	}
	return installRelease(ctx, c, rel, rep)
}

// printUpdateCheck répond à argonis update --check.
func printUpdateCheck(newer bool, tag string) {
	if newer {
		fmt.Printf("Version %s disponible (installée : %s). Lancez : sudo argonis update\n", tag, version)
		return
	}
	fmt.Printf("Argonis %s est à jour.\n", version)
}

// restartStale : binaire à jour, mais un service peut encore tourner sur l'ancien (une mise
// à jour dont le redémarrage a échoué). Le redémarrer termine la mise à jour.
func restartStale(ctx context.Context) error {
	stale := staleUnits(ctx, machineUnits())
	if len(stale) == 0 {
		return nil
	}
	fmt.Printf("Mais %s tourne encore sur l'ancienne version.\n", strings.Join(stale, ", "))
	if os.Geteuid() != 0 {
		return errors.New("redémarrage nécessaire : sudo argonis restart")
	}
	return restartUnits(ctx, stale)
}

// installRelease télécharge la version, vérifie qu'elle démarre, remplace le binaire et
// laisse le nouveau binaire réécrire les unités et redémarrer les services.
func installRelease(ctx context.Context, c *update.Client, rel update.Release, rep updateReport) error {
	rep.set(ctx, "running", "téléchargement de "+rel.Tag)
	fmt.Printf("Téléchargement d'Argonis %s…\n", rel.Tag)
	dir, err := os.MkdirTemp("", "argonis-update-")
	if err != nil {
		return rep.fail(ctx, err)
	}
	defer func() { _ = os.RemoveAll(dir) }() // dossier temporaire : rien à faire d'un échec
	bin, err := downloadChecked(ctx, c, rel, dir)
	if err != nil {
		return rep.fail(ctx, err)
	}
	target, err := os.Executable()
	if err != nil {
		return rep.fail(ctx, err)
	}
	if target, err = filepath.EvalSymlinks(target); err != nil {
		return rep.fail(ctx, err)
	}
	if err := update.Install(bin, target); err != nil {
		return rep.fail(ctx, err)
	}
	fmt.Printf("Binaire remplacé (%s). Redémarrage des services…\n", target)
	rep.set(ctx, "ok", "installé : "+rel.Tag)

	// Le nouveau binaire réécrit les unités systemd si besoin, garde la configuration
	// et redémarre les services de cette machine.
	cmd := exec.CommandContext(ctx, target, "setup", "--yes") //nolint:gosec // G204 : target est ce binaire-ci, remplacé à l'instant
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return rep.fail(ctx, fmt.Errorf("binaire installé mais redémarrage en échec: %w", err))
	}
	fmt.Printf("Argonis %s installé.\n", rel.Tag)
	return nil
}

// downloadChecked télécharge la version (10 min au plus : un téléchargement qui n'avance
// plus ne doit pas laisser l'écran sur « en cours ») puis vérifie, garde-fou, que le
// nouveau binaire démarre et annonce la bonne version.
func downloadChecked(ctx context.Context, c *update.Client, rel update.Release, dir string) (string, error) {
	dctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	bin, err := c.Download(dctx, rel, dir)
	if err != nil {
		return "", err
	}
	out, err := exec.CommandContext(ctx, bin, "version").Output() //nolint:gosec // G204 : binaire vérifié par SHA-256, lancé sans shell
	if err != nil || strings.TrimSpace(string(out)) != rel.Tag {
		return "", fmt.Errorf("le binaire téléchargé ne répond pas comme attendu (version %q)", strings.TrimSpace(string(out)))
	}
	return bin, nil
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
	out, err := exec.CommandContext(ctx, "systemd-run", "--collect", "--quiet", "--unit=argonis-update", //nolint:gosec // G204 : systemd-run en dur, exe est ce binaire-ci
		"--description=Mise à jour d'Argonis", exe, "update").CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemd-run: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
