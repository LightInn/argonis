package main

import (
	"cmp"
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

	"github.com/LightInn/argonis/internal/collector"
	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/notify"
	"github.com/LightInn/argonis/internal/secondary"
	"github.com/LightInn/argonis/internal/setup"
	"github.com/LightInn/argonis/internal/store"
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

// parseSetupArgs lit le rôle où qu'il soit parmi les options : deploy/install.sh, sans terminal,
// lance « setup --yes secondaire --token … ». Un argument qui n'est pas compris (rôle mal
// écrit, second rôle, option inconnue) est une erreur : jamais installer autre chose que demandé.
func parseSetupArgs(args []string) (setupOpts, error) {
	var o setupOpts
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, setupUsage) }
	fs.StringVar(&o.token, "token", "", "jeton d'ajout donné par le principal")
	fs.StringVar(&o.join, "join", "", "adresse du principal")
	fs.StringVar(&o.name, "name", "", "nom de cette machine")
	fs.BoolVar(&o.yes, "yes", false, "aucune question")
	fs.BoolVar(&o.dry, "dry-run", false, "ne rien modifier")
	for {
		if err := fs.Parse(args); err != nil {
			return o, err
		}
		args = fs.Args()
		if len(args) == 0 {
			if o.role == setup.Primary && o.token != "" {
				return o, errors.New("un jeton d'ajout (--token) fait un secondaire, pas un principal")
			}
			return o, nil
		}
		if o.role != "" {
			fs.Usage()
			return o, fmt.Errorf("argument en trop : %q", args[0])
		}
		switch args[0] {
		case "primary", "principal":
			o.role = setup.Primary
		case "secondary", "secondaire":
			o.role = setup.Secondary
		default:
			fs.Usage()
			return o, fmt.Errorf("rôle inconnu : %q (principal ou secondaire)", args[0])
		}
		args = args[1:]
	}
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
	role := "principal"
	if p.Role == setup.Secondary {
		role = "secondaire"
	}
	switch {
	case p.Keep:
		fmt.Printf("\n  Argonis %s est en place (%s), configuration gardée.\n", version, role)
	case d.Existing != "":
		fmt.Printf("\n  Argonis %s est reconfiguré (%s).\n", version, role)
	default:
		fmt.Printf("\n  Argonis %s est installé en %s.\n", version, role)
	}
	scanning := firstScan(ctx, p, d)
	printDockerNote(p, d)
	if p.Role == setup.Secondary {
		// Le service redémarré envoie son inventaire aussitôt.
		fmt.Print("  Son inventaire part maintenant ; il arrive sur le principal dans quelques minutes.\n")
		fmt.Print("\n  Journal : journalctl -u argonis-secondary -f\n\n")
		return
	}
	switch {
	case d.Existing == "":
		fmt.Println("  Le premier inventaire part maintenant et prend quelques minutes : l'Aperçu du dashboard montre son avancement.")
	case scanning:
		fmt.Println("  Les sources lues ont changé : une analyse part maintenant, l'Aperçu du dashboard montre son avancement.")
	}
	if p.Keep {
		fmt.Println()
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

// firstScan : après un setup qui change les sources lues (Docker repassé en auto ou coupé,
// Coolify relié ou retiré) sur un principal déjà installé, demande au collecteur redémarré
// une analyse tout de suite plutôt qu'à son heure. Une installation neuve analyse d'elle-même,
// un secondaire aussi à chaque démarrage.
func firstScan(ctx context.Context, p setup.Plan, d setup.Detected) bool {
	if p.Role != setup.Primary || d.Existing != setup.Primary || !sourcesChanged(p, d) {
		return false
	}
	db := cmp.Or(d.Current["ARGONIS_DB"], "/var/lib/argonis/argonis.db")
	st, err := store.Open(ctx, db)
	if err != nil {
		fmt.Printf("  Analyse non demandée (%v) : bouton « Analyser maintenant » du dashboard.\n", err)
		return false
	}
	defer func() { _ = st.Close() }()
	if err := st.RequestScan(ctx, collector.KindFull); err != nil {
		fmt.Printf("  Analyse non demandée (%v) : bouton « Analyser maintenant » du dashboard.\n", err)
		return false
	}
	return true
}

// sourcesChanged : le plan change ce que le collecteur lit (Docker, Coolify).
func sourcesChanged(p setup.Plan, d setup.Detected) bool {
	cur := d.Current
	old := config.Mode(cmp.Or(cur["ARGONIS_DOCKER"], "true")) // défaut des versions qui n'écrivaient pas auto
	readOld, readNew := config.Enabled(old, d.Docker), config.Enabled(p.Docker, d.Docker)
	if readOld != readNew {
		return true
	}
	return !p.Keep && strings.TrimRight(cur["ARGONIS_COOLIFY_URL"], "/") != strings.TrimRight(p.CoolifyURL, "/")
}

// printDockerNote : Docker tourne mais la configuration le coupe, et l'installation sans
// questions (--yes) l'a gardé ainsi : le dire, avec la ligne à changer. Une réponse « non »
// à l'assistant ne se répète pas.
func printDockerNote(p setup.Plan, d setup.Detected) {
	if p.Docker != config.ModeOff || !d.Docker || p.DockerSet {
		return
	}
	unit := "argonis-collector"
	if p.Role == setup.Secondary {
		unit = "argonis-secondary"
	}
	fmt.Printf("\n  Docker tourne ici (%d conteneurs) mais n'est pas lu : ARGONIS_DOCKER=false.\n", d.Containers)
	fmt.Println("  Pour le lire dès qu'il est là :")
	fmt.Println("    sudo sed -i -E 's/^ARGONIS_DOCKER=(false|False|FALSE|0|f|F)$/ARGONIS_DOCKER=auto/' /etc/argonis/*.env")
	fmt.Printf("    sudo systemctl restart %s\n", unit)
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
