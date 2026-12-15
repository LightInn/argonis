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

func runSetup(ctx context.Context, args []string) error {
	role := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "primary", "principal":
			role = setup.Primary
		case "secondary", "secondaire":
			role = setup.Secondary
		default:
			return errors.New(setupUsage)
		}
		args = args[1:]
	}
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, setupUsage) }
	token := fs.String("token", "", "jeton d'ajout donné par le principal")
	join := fs.String("join", "", "adresse du principal")
	name := fs.String("name", "", "nom de cette machine")
	yes := fs.Bool("yes", false, "aucune question")
	dry := fs.Bool("dry-run", false, "ne rien modifier")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if os.Geteuid() != 0 && !*dry {
		return errors.New("à lancer en root : sudo argonis setup")
	}

	d := setup.Detect(ctx, "/")
	interactive := !*yes && *token == "" && term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
	var p setup.Plan
	if interactive {
		w := setup.Wizard{In: os.Stdin, Out: os.Stdout, D: d, Check: setup.CheckCoolify, Test: testHook}
		if err := w.Ask(ctx, &p); err != nil {
			return err
		}
	} else {
		if role == "" {
			switch {
			case *token != "":
				role = setup.Secondary
			case d.Existing != "":
				role = d.Existing
			default:
				role = setup.Primary
			}
		}
		p = setup.Defaults(d, role)
		p.Keep = d.Existing == role && *token == ""
		if *name != "" {
			p.NodeName = *name
		}
		p.JoinToken, p.JoinURL = strings.TrimSpace(*token), *join
		if role == setup.Secondary && !p.Keep && p.JoinToken == "" {
			return errors.New("secondaire : précisez --token (donné par le principal : sudo argonis token)")
		}
	}

	if *dry {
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
	finishSetup(p, d)
	return nil
}

func finishSetup(p setup.Plan, d setup.Detected) {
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
	addr := "ADRESSE-DE-CE-SERVEUR"
	if p.Address != "" {
		addr = p.Address
	} else if len(d.Addresses) > 0 {
		addr = d.Addresses[0]
	}
	fmt.Println("\n  Dashboard")
	if strings.HasPrefix(p.Listen, "127.0.0.1:") {
		fmt.Printf("    Depuis votre poste : ssh -L %s:127.0.0.1:%s root@%s\n", setup.DashboardPort, setup.DashboardPort, addr)
		fmt.Printf("    puis ouvrez http://localhost:%s\n", setup.DashboardPort)
	} else {
		fmt.Printf("    http://%s:%s  (utilisateur argonis, mot de passe : %s)\n", addr, setup.DashboardPort, p.Password)
	}
	if p.CoolifyURL == "" {
		fmt.Println("\n  Coolify non relié. Pour le faire plus tard : sudo argonis setup")
	}
	if p.Ingest {
		fmt.Println("\n  Ajouter une machine")
		self, _ := os.Executable()
		cert := filepath.Join("/var/lib/argonis/tls", "cert.pem")
		for i := 0; i < 20 && !fileExists(cert); i++ {
			time.Sleep(500 * time.Millisecond)
		}
		if err := runCommand(self, "token"); err != nil {
			fmt.Println("    Jeton indisponible pour l'instant : relancez sudo argonis token dans un moment.")
		}
		fmt.Printf("    Pare-feu : ouvrez le port %s aux seules adresses de vos secondaires.\n", setup.IngestPort)
	}
	if p.API {
		fmt.Println("\n  Application desktop")
		fmt.Println("    Appairer : sudo argonis device pair, ou le bouton « Appairer un appareil » du dashboard.")
	}
	fmt.Print("\n  Journaux : journalctl -u argonis-collector -u argonis-web -f\n\n")
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func runCommand(name string, args ...string) error {
	cmd := exec.Command(name, args...)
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
	return notify.NewSender(version).Send(ctx, hooks[0], notify.Alert{Title: "Argonis : test des alertes", Test: true})
}
