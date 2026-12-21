package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/LightInn/argonis/internal/notify"
	"github.com/LightInn/argonis/internal/secondary"
	"github.com/LightInn/argonis/internal/setup"
)

const setupUsage = `usage : sudo argonis setup [principal|secondaire] [options]

Sans option, un assistant pose les questions. Options pour une installation sans questions :
  --token argonis1.…   rejoindre un principal (rôle secondaire)
  --join https://…     adresse du principal, pour un jeton qui ne la contient pas
  --name nom           nom de cette machine
  --yes                aucune question : garde la configuration existante, sinon valeurs par défaut
  --dry-run            pose les questions et affiche le résultat sans rien modifier
`

// setupOpts : les options de argonis setup.
type setupOpts struct {
	role, token, join, name string
	yes, dry                bool
}

func parseSetupArgs(args []string) (setupOpts, error) {
	var o setupOpts
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "primary", "principal":
			o.role = setup.Primary
		case "secondary", "secondaire":
			o.role = setup.Secondary
		default:
			return o, errors.New(setupUsage)
		}
		args = args[1:]
	}
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, setupUsage) }
	fs.StringVar(&o.token, "token", "", "jeton d'ajout donné par le principal")
	fs.StringVar(&o.join, "join", "", "adresse du principal")
	fs.StringVar(&o.name, "name", "", "nom de cette machine")
	fs.BoolVar(&o.yes, "yes", false, "aucune question")
	fs.BoolVar(&o.dry, "dry-run", false, "ne rien modifier")
	err := fs.Parse(args)
	return o, err
}

func runSetup(ctx context.Context, args []string) error {
	o, err := parseSetupArgs(args)
	if err != nil {
		return err
	}
	if os.Geteuid() != 0 && !o.dry {
		return errors.New("à lancer en root : sudo argonis setup")
	}
	d := setup.Detect(ctx, "/")
	p, err := setupPlan(ctx, o, d)
	if err != nil {
		return err
	}
	if o.dry {
		if err := p.Validate(); err != nil {
			return err
		}
		fmt.Printf("\n  Simulation, rien n'a été modifié.\n\n    %s\n\n", strings.ReplaceAll(setup.Summary(p, d), "\n", "\n    "))
		return nil
	}
	fmt.Println("\n  Installation…")
	sys := setup.Sys{
		Root:  "/",
		Run:   runCommand,
		Chown: chown,
		Out:   os.Stdout,
		Wait:  2 * time.Second,
		Join: func(ctx context.Context, url, token, name, keyPath, conf string) error {
			return secondary.Join(ctx, url, token, name, keyPath, conf, version)
		},
	}
	if err := setup.Apply(ctx, sys, p); err != nil {
		return err
	}
	finishSetup(ctx, p, d)
	return nil
}

// setupPlan : les réponses de l'assistant sur un terminal, sinon le plan tiré des options
// et de ce qui est déjà installé.
func setupPlan(ctx context.Context, o setupOpts, d setup.Detected) (setup.Plan, error) {
	var p setup.Plan
	if !o.yes && o.token == "" && term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())) {
		w := setup.Wizard{In: os.Stdin, Out: os.Stdout, D: d, Check: setup.CheckCoolify, Test: testHook}
		err := w.Ask(ctx, &p)
		return p, err
	}
	role := setupRole(o, d)
	p = setup.Defaults(d, role)
	p.Keep = d.Existing == role && o.token == ""
	if o.name != "" {
		p.NodeName = o.name
	}
	p.JoinToken, p.JoinURL = strings.TrimSpace(o.token), o.join
	if role == setup.Secondary && !p.Keep && p.JoinToken == "" {
		return p, errors.New("secondaire : précisez --token (donné par le principal : sudo argonis token)")
	}
	return p, nil
}

// setupRole : le rôle demandé, sinon secondaire avec un jeton, sinon le rôle déjà
// installé, sinon principal.
func setupRole(o setupOpts, d setup.Detected) string {
	switch {
	case o.role != "":
		return o.role
	case o.token != "":
		return setup.Secondary
	case d.Existing != "":
		return d.Existing
	}
	return setup.Primary
}

func finishSetup(ctx context.Context, p setup.Plan, d setup.Detected) {
	fmt.Printf("\n  Argonis %s est installé", version)
	if p.Role == setup.Secondary {
		fmt.Print(" en secondaire. Son premier inventaire arrive sur le principal dans quelques minutes.\n")
		fmt.Print("\n  Journal : journalctl -u argonis-secondary -f\n\n")
		return
	}
	fmt.Print(" en principal. Le premier inventaire prend quelques minutes.\n")
	if p.Keep {
		fmt.Print("\n  Configuration inchangée. Pour la modifier : sudo argonis setup\n\n")
		return
	}
	printDashboardAccess(p, d)
	fmt.Println("    La suite se fait là : le dashboard propose, une étape à la fois, ce qui manque.")
	if p.Ingest {
		printJoinToken(ctx)
	}
	if p.API {
		fmt.Println("\n  Application desktop")
		fmt.Println("    Appairer : sudo argonis device pair, ou le bouton « Appairer un appareil » du dashboard.")
	}
	fmt.Print("\n  Journaux : journalctl -u argonis-collector -u argonis-web -f\n\n")
}

// printDashboardAccess dit comment ouvrir le dashboard : tunnel SSH s'il n'écoute qu'en
// local, adresse et mot de passe sinon.
func printDashboardAccess(p setup.Plan, d setup.Detected) {
	addr := "ADRESSE-DE-CE-SERVEUR"
	if p.Address != "" {
		addr = p.Address
	} else if len(d.Addresses) > 0 {
		addr = d.Addresses[0]
	}
	fmt.Println("\n  Dashboard")
	if p.DashboardURL != "" && !strings.HasPrefix(p.Listen, "0.0.0.0:") {
		printProxySteps(p)
		return
	}
	if strings.HasPrefix(p.Listen, "127.0.0.1:") {
		fmt.Printf("    Depuis votre poste : ssh -L %s:127.0.0.1:%s root@%s\n", setup.DashboardPort, setup.DashboardPort, addr)
		fmt.Printf("    puis ouvrez http://localhost:%s\n", setup.DashboardPort)
		fmt.Println("    Les liens des alertes ne s'ouvriront que sur ce poste : un domaine en HTTPS les ouvre partout (Réglages › Accès).")
		return
	}
	fmt.Printf("    http://%s:%s  (utilisateur argonis, mot de passe : %s)\n", addr, setup.DashboardPort, p.Password)
	fmt.Println("    Attention : en HTTP, ce mot de passe passe en clair et les passkeys ne marchent pas.")
	fmt.Println("    Plus sûr : relancez sudo argonis setup et choisissez le tunnel SSH ou un proxy HTTPS.")
}

// printProxySteps dit quoi configurer dans le proxy HTTPS pour joindre le dashboard.
func printProxySteps(p setup.Plan) {
	domain := strings.TrimPrefix(p.DashboardURL, "https://")
	if strings.HasPrefix(p.Listen, setup.DockerHost+":") {
		fmt.Println("    Dans Coolify › Servers › Proxy › Dynamic Configurations, ajoutez argonis.yaml :")
		fmt.Printf("      http: {routers: {argonis: {rule: \"Host(`%s`)\", entryPoints: [https], service: argonis, tls: {certResolver: letsencrypt}}},\n", domain)
		fmt.Printf("             services: {argonis: {loadBalancer: {servers: [{url: \"http://host.docker.internal:%s\"}]}}}}\n", setup.DashboardPort)
	} else {
		fmt.Printf("    Dans le Caddyfile : %s { reverse_proxy %s }\n", domain, p.Listen)
	}
	fmt.Printf("    Puis ouvrez %s et ajoutez une passkey (code : sudo argonis passkey add).\n", p.DashboardURL)
}

// printJoinToken affiche un premier jeton d'ajout de machine, une fois le certificat créé
// par le dashboard (10 s au plus).
func printJoinToken(ctx context.Context) {
	fmt.Println("\n  Ajouter une machine")
	self, _ := os.Executable()
	cert := filepath.Join("/var/lib/argonis/tls", "cert.pem")
	for i := 0; i < 20 && !fileExists(cert); i++ {
		time.Sleep(500 * time.Millisecond)
	}
	if err := runCommand(ctx, self, "token"); err != nil {
		fmt.Println("    Jeton indisponible pour l'instant : relancez sudo argonis token dans un moment.")
	}
	fmt.Printf("    Pare-feu : ouvrez le port %s aux seules adresses de vos secondaires.\n", setup.IngestPort)
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// runCommand lance une commande système (setup.Sys.Run) : un nom en dur de l'installation
// (id, useradd, systemctl) ou ce binaire-ci.
func runCommand(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204 : noms en dur de l'installation, arguments sans shell
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if name == "id" {
		cmd.Stdout, cmd.Stderr = nil, nil
	}
	return cmd.Run()
}

func chown(path, owner, group string) error {
	u, err := user.Lookup(owner)
	if err != nil {
		return err
	}
	g, err := user.LookupGroup(group)
	if err != nil {
		return err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(g.Gid)
	return os.Chown(path, uid, gid)
}

// testHook envoie un message de test à une destination d'alerte.
func testHook(ctx context.Context, hook string) error {
	hooks, err := notify.ParseHooks(hook)
	if err != nil {
		return err
	}
	return notify.NewSender(version).Send(ctx, hooks[0], notify.Alert{Test: true})
}
