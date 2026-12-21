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
		return false, updateFailed, "à lancer en root : sudo argonis update"
	}
	return true, "", ""
}

// updateFailed : l'état d'une mise à jour en échec (dashboard, fichier --result).
const updateFailed = "error"

// updateOpts : les options de argonis update.
type updateOpts struct {
	check, force bool
	tag          string
	// result : fichier où écrire l'issue (followUpdate, le secondaire qui suit son principal),
	// absent de l'aide : ce n'est pas une option à taper.
	result string
}

func parseUpdateArgs(args []string) (updateOpts, error) {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, updateUsage) }
	check := fs.Bool("check", false, "vérifier seulement")
	tag := fs.String("version", "", "version précise")
	force := fs.Bool("force", false, "réinstaller même si à jour")
	result := fs.String("result", "", "fichier où écrire l'issue")
	err := fs.Parse(args)
	return updateOpts{check: *check, force: *force, tag: *tag, result: *result}, err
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
	r.set(ctx, updateFailed, err.Error())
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
	st, err := openCommandStore(ctx, cfg.DBPath)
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
	var note string // ce qui a été fait, quand rien n'a échoué
	if o.result != "" {
		defer func() { writeUpdateResult(o.result, err, note) }()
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
		note = outMsg
		rep.set(ctx, outState, outMsg)
		if outState == updateFailed {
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

// writeUpdateResult écrit l'issue de la mise à jour pour followUpdate : « error » ou « ok » sur
// la première ligne, puis le message.
func writeUpdateResult(path string, err error, note string) {
	state, msg := "ok", note
	if err != nil {
		state, msg = updateFailed, err.Error()
	}
	if werr := os.WriteFile(path, []byte(state+"\n"+msg+"\n"), 0o600); werr != nil {
		fmt.Fprintln(os.Stderr, "attention : issue de la mise à jour non écrite :", werr)
	}
}

// followUpdate : la mise à jour d'un secondaire qui suit son principal (secondary.Agent.Follow).
// Comme startUpdate, elle tourne dans une unité systemd temporaire, mais il en attend l'issue :
// réussie, elle redémarre ce service et ce processus s'arrête avec ; sinon, l'erreur dit
// pourquoi (lue dans result, que la commande écrit), et le principal l'affichera.
func followUpdate(result string) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if exe, err = filepath.EvalSymlinks(exe); err != nil {
			return err
		}
		// Issue d'une tentative précédente : effacée, pour ne pas la relire.
		_ = os.Remove(result)
		out, err := exec.CommandContext(ctx, "systemd-run", "--wait", "--collect", "--quiet", "--unit=argonis-update", //nolint:gosec // G204 : systemd-run en dur, exe est ce binaire-ci
			"--description=Mise à jour d'Argonis", exe, "update", "--result", result).CombinedOutput()
		state, msg := readUpdateResult(result)
		switch {
		case state == updateFailed && msg != "":
			return errors.New(msg)
		case err != nil:
			return fmt.Errorf("systemd-run: %w: %s", err, strings.TrimSpace(string(out)))
		case msg != "":
			return errors.New("rien n'a été installé : " + msg)
		}
		return nil
	}
}

// readUpdateResult lit le fichier écrit par writeUpdateResult ("" : absent).
func readUpdateResult(path string) (state, msg string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", ""
	}
	state, msg, _ = strings.Cut(strings.TrimSpace(string(b)), "\n")
	return state, strings.TrimSpace(msg)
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
