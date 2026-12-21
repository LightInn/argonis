// Commande argonis : surveillance des failles de machines et de leurs conteneurs.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/where"
)

// version est fixée à la compilation : -ldflags "-X main.version=…".
var version = "dev"

// Fichiers de configuration que systemd donne aux services, relus par les commandes
// lancées à la main.
const (
	envMain      = "/etc/argonis/argonis.env"
	envCollector = "/etc/argonis/collector.env"
	envSecondary = "/etc/argonis/secondary.env"
	envWeb       = "/etc/argonis/web.env"
)

const usage = `argonis %s

Installation :
  sudo argonis setup               assistant d'installation et de configuration (principal ou secondaire)

Principal :
  argonis collect                  collecteur (root) : inventaire et correspondance OSV en boucle
  argonis serve                    dashboard web et réception des secondaires (sans privilèges)
  argonis scan                     une analyse complète immédiate, avec résumé
  argonis token [--ttl 1h]         jeton pour ajouter une machine
  argonis node list                machines enregistrées
  argonis node revoke <nom>        révoque une machine
  argonis device pair              QR code pour appairer l'application desktop
  argonis device list              appareils appairés
  argonis device approve|revoke <id>
  argonis passkey add              code à usage unique pour enregistrer une passkey du dashboard
  argonis passkey add --lecture    même chose, pour un collègue en lecture seule
  argonis passkey list             passkeys du dashboard
  argonis passkey revoke <id>      révoque une passkey et ferme ses sessions
  argonis passkey sessions [--close <id>|--close-all]  sessions ouvertes du dashboard
  argonis settings repair          met de côté des réglages enregistrés illisibles (connexion refusée)
  argonis settings export [--secrets] [--output f]  sauvegarde des réglages (secrets seulement chiffrés par age)
  argonis settings import [--dry-run] fichier.json   les restaure, pour un second serveur à l'identique
  argonis notify test              message de test vers chaque destination d'alerte
  argonis mcp                      serveur MCP en lecture seule sur stdin/stdout (assistants IA)
  argonis export [--format csv|json|md] [--all]  les failles de la base, ou l'état de la flotte (md)

CI :
  argonis check [dossier] [--image app.tar] [--min urgent|haute|moyenne] [--kev] [--format text|json|sarif|codequality]
                [--baseline f | --write-baseline f]
                                   analyse un projet ou une image sans serveur ; code 3 au-dessus du seuil, exceptions : .argonis-ignore

Secondaire :
  argonis secondary join --token argonis1.… [--join https://principal:8485] [--name nom]
  argonis secondary run            inventaire et envoi au principal en boucle (root)
  argonis secondary status         vérifie le lien avec le principal (adresse, certificat, clé)
  argonis scan                     sur un secondaire : un inventaire envoyé au principal tout de suite

  argonis status                   état des services en une ligne chacun : en marche, version,
                                   dernière analyse, base (code 1 si l'un ne répond pas)
  argonis restart                  redémarre les services Argonis de cette machine (root)

  argonis update [--check] [--version vX.Y.Z]  met à jour vers la dernière version, ou celle-ci (root)
  argonis bump check <dépôt>       liste les mises à jour disponibles (Flux, Terraform, Ansible, Docker…)
  argonis bump apply <dépôt> [--pr]  applique les mises à jour et ouvre une demande de fusion
  argonis version

La configuration se fait par variables d'environnement (voir docs/variables.md).
`

// command : une sous-commande, avec les arguments qui la suivent.
type command func(ctx context.Context, args []string) error

func main() { os.Exit(run()) }

// run lance la sous-commande demandée et renvoie le code de sortie du processus.
func run() int {
	level := slog.LevelInfo
	if os.Getenv("ARGONIS_DEBUG") != "" {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))

	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, version)
		return 2
	}
	cmd, ok := commands()[os.Args[1]]
	if !ok {
		fmt.Fprintf(os.Stderr, usage, version)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := cmd(ctx, os.Args[2:]); err != nil {
		if code, ok := errors.AsType[exitCodeError](err); ok {
			return int(code)
		}
		// Un arrêt demandé (SIGTERM de systemd, Ctrl-C) n'est pas une panne : ni ERROR au journal,
		// ni code d'échec qui marquerait l'unité « failed ».
		if ctx.Err() != nil && errors.Is(err, context.Canceled) {
			slog.Info("arrêt demandé")
			return 0
		}
		// Un conseil d'hôte (sudo argonis…, journalctl…) se dit pour l'endroit où tourne Argonis.
		slog.Error("argonis", "erreur", where.Detect().Say(err.Error()))
		return 1
	}
	return 0
}

// commands : la table des sous-commandes.
func commands() map[string]command {
	printVersion := func(context.Context, []string) error { fmt.Println(version); return nil }
	printHelp := func(context.Context, []string) error { fmt.Printf(usage, version); return nil }
	return map[string]command{
		"setup":     onMachine("setup", runSetup),
		"install":   onMachine("setup", runSetup),
		"mcp":       withEnv(noArgs(runMCP), envMain),
		"export":    withEnv(runExport, envMain),
		"settings":  withEnv(runSettings, envMain, envCollector),
		checkName:   runCheck,
		"notify":    withEnv(runNotify, envMain, envCollector),
		"collect":   noArgs(cmdCollect),
		"serve":     noArgs(runServe),
		"scan":      noArgs(cmdScan),
		"restart":   onMachine("restart", noArgs(runRestart)),
		"status":    withEnv(runStatus, envMain, envCollector, envWeb),
		"token":     withEnv(runToken, envMain),
		"node":      withEnv(runNode, envMain),
		"device":    withEnv(runDevice, envMain),
		"passkey":   withEnv(runPasskey, envMain, envWeb),
		"secondary": runSecondary,
		cmdUpdate:   onMachine(cmdUpdate, runUpdate),
		"bump":      runBump,
		"version":   printVersion,
		"--version": printVersion,
		"-v":        printVersion,
		"help":      printHelp,
		"--help":    printHelp,
		"-h":        printHelp,
	}
}

// onMachine : une commande qui n'a de sens que sur une machine où Argonis est installé en
// service (assistant, mise à jour, redémarrage). Dans un pod ou un conteneur, elle dit ce qui en
// tient lieu : le chart, kubectl, l'image. argonis update --check, qui n'installe rien, passe.
func onMachine(name string, cmd command) command {
	return func(ctx context.Context, args []string) error {
		p := where.Detect()
		if p.OnHost() || (name == cmdUpdate && slices.Contains(args, "--check")) {
			return cmd(ctx, args)
		}
		return errors.New(notOnMachine(name, p))
	}
}

// cmdUpdate : la sous-commande de mise à jour.
const cmdUpdate = "update"

// notOnMachine : ce qui remplace la commande name là où tourne Argonis (pod ou conteneur).
func notOnMachine(name string, p where.Place) string {
	pod := p.InPod()
	switch {
	case name == cmdUpdate && pod:
		return "dans Kubernetes, Argonis se met à jour par son chart : " + p.Upgrade("") + " (ou Flux, qui suit les versions du chart : deploy/flux)"
	case name == cmdUpdate:
		return "dans un conteneur, Argonis se met à jour par son image : " + p.Upgrade("")
	case name == "restart":
		return "Argonis ne tourne pas ici en service systemd : " + p.Restart()
	case pod:
		return "dans Kubernetes, Argonis se règle par les valeurs du chart (helm upgrade " + p.Release + " " + where.Chart + " -n " + p.Namespace +
			" --reuse-values --set …) et par les Réglages du dashboard : pas d'assistant"
	}
	return "dans un conteneur, Argonis se règle par son environnement (-e ARGONIS_…) et par les Réglages du dashboard : pas d'assistant"
}

// withEnv charge les fichiers de configuration du service avant la commande.
func withEnv(cmd command, files ...string) command {
	return func(ctx context.Context, args []string) error {
		for _, f := range files {
			loadEnvFile(f)
		}
		return cmd(ctx, args)
	}
}

// noArgs adapte une commande qui n'attend aucun argument.
func noArgs(f func(context.Context) error) command {
	return func(ctx context.Context, _ []string) error { return f(ctx) }
}

// cmdCollect lance le collecteur, que seul un principal a.
func cmdCollect(ctx context.Context) error {
	if isSecondary() {
		return errors.New("cette machine est un secondaire : elle n'a pas de collecteur, c'est le service argonis-secondary qui envoie l'inventaire au principal " +
			"(état : systemctl status argonis-secondary, journal : journalctl -u argonis-secondary ; envoi immédiat : sudo argonis scan)")
	}
	return runCollect(ctx)
}

// cmdScan analyse tout de suite ; sur un secondaire, envoie l'inventaire au principal.
func cmdScan(ctx context.Context) error {
	if isSecondary() {
		return runSecondary(ctx, []string{secondaryOnce})
	}
	return runScan(ctx)
}

// openStore lit la configuration et ouvre la base.
func openStore(ctx context.Context) (config.Config, *store.Store, error) {
	cfg, err := config.FromEnv()
	if err != nil {
		return cfg, nil, err
	}
	st, err := openCommandStore(ctx, cfg.DBPath)
	return cfg, st, err
}

// commandPatience : une commande lancée à la main attend la base 2 min au plus, et le dit
// sur commandErr (variables : les tests les raccourcissent et lisent la phrase).
var (
	commandPatience           = 2 * time.Minute
	commandErr      io.Writer = os.Stderr
)

// openCommandStore ouvre la base pour une commande lancée à la main (token, node, device,
// passkey, settings…). Si le collecteur tient le verrou d'écriture (sa mise à niveau de la
// base après une mise à jour, une longue écriture), elle dit en une phrase ce qu'elle attend,
// réessaie, et renonce au bout de commandPatience : jamais plusieurs minutes de silence.
// Les services (collect, serve) gardent store.Open, qui attend sans rien dire.
func openCommandStore(ctx context.Context, path string) (*store.Store, error) {
	return store.OpenPatient(ctx, path, store.Patience{Max: commandPatience, Waiting: func() {
		_, _ = fmt.Fprintf(commandErr, "La base est occupée : le collecteur y écrit (mise à niveau ou analyse en cours). Nouvel essai pendant %s au plus…\n", ago(commandPatience))
	}})
}

// isSecondary dit si cette machine a été installée en secondaire : configuration de
// liaison présente et pas de collecteur.
func isSecondary() bool {
	_, err := os.Stat(envSecondary)
	_, cerr := os.Stat(filepath.Join(unitDir, "argonis-collector.service"))
	return err == nil && cerr != nil
}

// fileEnv : les variables que loadEnvFile a posées.
var fileEnv = map[string]bool{}

// loadEnvFile charge un fichier KEY=valeur pour les commandes lancées à la main, comme
// systemd charge ses EnvironmentFile= : un fichier chargé après un autre l'emporte sur lui
// (secondary.env sur argonis.env). Une variable déjà dans l'environnement du processus garde
// sa valeur. Avant, le premier fichier l'emportait : un nom de machine resté dans argonis.env
// après un nouvel enregistrement faisait parler `argonis status` sous un autre nom que le
// service, et le principal répondait « machine inconnue ».
func loadEnvFile(path string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := envLine(line)
		if !ok {
			continue
		}
		if _, set := os.LookupEnv(k); !set || fileEnv[k] {
			_ = os.Setenv(k, v)
			fileEnv[k] = true
		}
	}
}

// unloadEnvFiles retire ce que loadEnvFile a posé, pour recharger d'autres fichiers à la
// manière d'un autre service.
func unloadEnvFiles() {
	for k := range fileEnv {
		_ = os.Unsetenv(k)
		delete(fileEnv, k)
	}
}

// envLine lit une ligne KEY=valeur ; ok est faux pour un commentaire ou une ligne vide.
func envLine(line string) (key, value string, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", "", false
	}
	k, v, ok := strings.Cut(line, "=")
	if !ok {
		return "", "", false
	}
	return strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"'`), true
}

// hostLocal : le nom de la boucle locale.
const hostLocal = "localhost"

// isLoopback indique si l'adresse d'écoute n'est joignable que depuis la machine.
func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == hostLocal {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// splitList découpe une liste séparée par des virgules, des points-virgules ou des retours à la ligne.
func splitList(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == ' ' }) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}
