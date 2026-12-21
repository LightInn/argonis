package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/collector"
	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/ingest"
	"github.com/LightInn/argonis/internal/link"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/secondary"
)

// secondaryOnce : sous-commande « argonis secondary once », un seul envoi au principal.
const secondaryOnce = "once"

var errSecondaryUsage = errors.New("usage : argonis secondary join … | argonis secondary run | argonis secondary status")

func runSecondary(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errSecondaryUsage
	}
	if args[0] != "join" { // lancé à la main : la configuration que systemd donne au service
		loadSecondaryEnv(envMain, envSecondary)
	}
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	if args[0] == "join" {
		return secondaryJoin(ctx, cfg, args[1:])
	}
	// Pod du chart en mode secondaire : configuration lue de l'environnement (secondary_env.go).
	secret, err := joinFromEnv(&cfg)
	if err != nil {
		return err
	}
	switch args[0] {
	case secondaryOnce:
		return secondarySendOnce(ctx, cfg, secret)
	case "run":
		return secondaryRun(ctx, cfg, secret)
	case "status":
		return secondaryStatus(ctx, cfg, serviceEnv(ctx))
	}
	return errSecondaryUsage
}

// secondaryJoin enregistre cette machine auprès du principal.
func secondaryJoin(ctx context.Context, cfg config.Config, args []string) error {
	fs := flag.NewFlagSet("secondary join", flag.ExitOnError)
	primary := fs.String("join", "", "adresse du principal, ex. https://vps1.exemple.org:8485")
	token := fs.String("token", "", "jeton donné par le principal (argonis1.…)")
	name := fs.String("name", cfg.NodeName, "nom de cette machine")
	conf := fs.String("config", envSecondary, "fichier de configuration à écrire")
	_ = fs.Parse(args)
	if *primary == "" {
		if t, err := link.ParseToken(*token); err == nil {
			*primary = t.URL
		}
	}
	if *primary == "" || *token == "" {
		return errors.New("--token est obligatoire, et --join si le jeton ne contient pas l'adresse du principal")
	}
	if !ingest.ValidNodeName(*name) {
		return fmt.Errorf("nom de machine invalide : %q", *name)
	}
	if err := secondary.Join(ctx, *primary, *token, *name, cfg.NodeKey, *conf, version); err != nil {
		return err
	}
	fmt.Printf("%s enregistrée auprès de %s. Configuration écrite dans %s.\n", *name, *primary, *conf)
	return nil
}

// secondarySendOnce envoie un inventaire au principal tout de suite ; un échec lui est signalé.
func secondarySendOnce(ctx context.Context, cfg config.Config, secret string) error {
	a, cleanup, err := newAgent(ctx, cfg, secret)
	if err != nil {
		return err
	}
	defer cleanup()
	fmt.Printf("Cette machine est un secondaire : inventaire envoyé à %s (le service argonis-secondary le fait toutes les %s).\n", cfg.PrimaryURL, cfg.ScanInterval)
	if err := a.RunOnce(ctx); err != nil {
		if rerr := a.Client.ReportError(context.WithoutCancel(ctx), version, err); rerr != nil {
			slog.Warn("échec non signalé au principal", "erreur", rerr)
		}
		return fmt.Errorf("envoi au principal : %w", err)
	}
	fmt.Println("Inventaire reçu par le principal : la machine apparaît dans son dashboard, les failles sous quelques secondes.")
	return nil
}

// secondaryRun : le service du secondaire, inventaire et envoi en boucle.
func secondaryRun(ctx context.Context, cfg config.Config, secret string) error {
	a, cleanup, err := newAgent(ctx, cfg, secret)
	if err != nil {
		return err
	}
	defer cleanup()
	// Pilotage depuis le principal : liste fermée de tâches, venues chercher chaque minute.
	a.RemoteControl = envEnabled("ARGONIS_REMOTE_CONTROL")
	// Dans un pod, l'image est celle du chart : ni mise à jour du binaire ni redémarrage par
	// systemd. Le pilotage n'y garde que l'analyse demandée.
	if !cfg.Kubernetes {
		if envEnabled("ARGONIS_FOLLOW_PRIMARY") {
			a.Follow = followUpdate(filepath.Join(filepath.Dir(cfg.NodeKey), "follow-update"))
		}
		a.Restart, a.Update = startRestart, startUpdate
	}
	a.Intrusion = intrusionPlan(cfg)
	slog.Info("secondaire démarré", "version", version, "machine", cfg.NodeName, "principal", cfg.PrimaryURL, "intervalle", cfg.ScanInterval,
		"pilotage", a.RemoteControl)
	return a.Loop(ctx)
}

// intrusionPlan : le contrôle d'intrusion de cette machine, envoyé au principal ; nil dans un
// pod, où l'on ne lirait que son propre conteneur.
func intrusionPlan(cfg config.Config) *secondary.IntrusionPlan {
	if cfg.Place.InPod() {
		return nil
	}
	return &secondary.IntrusionPlan{
		Every: cfg.IntrusionEvery, Hour: cfg.IntrusionHour, LastPath: filepath.Join(filepath.Dir(cfg.NodeKey), "intrusion-last"),
		Pass: func(ctx context.Context) report.Intrusion { return collector.HostIntrusionPass(ctx, cfg.HostRoot) },
	}
}

// envEnabled : une option activée sauf si la variable vaut « false ».
func envEnabled(name string) bool {
	return !strings.EqualFold(strings.TrimSpace(os.Getenv(name)), "false")
}

// unregistered : la configuration de liaison manque. Si son fichier existe mais n'est lisible
// qu'en root, la machine est enregistrée : c'est la lecture qui est refusée, et refaire le setup
// casserait la liaison ; il suffit de relancer la commande avec sudo. Sinon, setup.
func unregistered(path, cmd, setup string) error {
	_, err := os.ReadFile(path)
	if errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("%s n'est lisible qu'en root (secondaire enregistré, lecture refusée) : lancez sudo argonis %s", path, cmd)
	}
	return errors.New("secondaire non enregistré : " + setup)
}

// newAgent prépare l'agent du secondaire à partir de sa configuration. secret : le jeton d'ajout
// de l'environnement (joinFromEnv), "" pour un secondaire enregistré par secondary join.
func newAgent(ctx context.Context, cfg config.Config, secret string) (*secondary.Agent, func(), error) {
	if cfg.PrimaryURL == "" || cfg.PrimaryPin == "" {
		if cfg.Kubernetes {
			return nil, nil, errors.New("secondaire sans principal : donnez le jeton d'ajout (join.token du chart, variable " + envJoinToken + ")")
		}
		return nil, nil, unregistered(envSecondary, "scan", "lancez d'abord argonis secondary join (ou sudo argonis setup)")
	}
	key, err := link.LoadOrCreateKey(cfg.NodeKey)
	if err != nil {
		return nil, nil, fmt.Errorf("clé de la machine (%s) : %w", cfg.NodeKey, err)
	}
	client := link.NewClient(cfg.PrimaryURL, cfg.PrimaryPin, cfg.NodeName, key)
	if secret != "" {
		if err := ensureJoined(ctx, client, secret); err != nil {
			return nil, nil, err
		}
	}
	iv, cleanup, err := newInventorier(cfg)
	if err != nil {
		return nil, nil, err
	}
	return &secondary.Agent{
		Inventorier: iv,
		Client:      client,
		Version:     version,
		Interval:    cfg.ScanInterval,
	}, cleanup, nil
}

// secondaryStatus vérifie, étape par étape, que ce secondaire peut parler au principal.
//
// Il interroge le principal exactement comme le service : mêmes fichiers dans le même ordre
// (voir loadSecondaryEnv), et, si le service tourne avec une autre identité que celle des
// fichiers (enregistré de nouveau sans redémarrage), avec la sienne. svc : l'environnement
// du service en marche, nil s'il est arrêté ou illisible.
func secondaryStatus(ctx context.Context, cfg config.Config, svc map[string]string) error {
	if run, changed := serviceIdentity(cfg, svc); changed {
		fmt.Printf("Le service tourne sous la machine %s (%s), mais la configuration dit %s (%s) :\n"+
			"elle a changé depuis son démarrage, redémarrez-le (sudo systemctl restart argonis-secondary).\n"+
			"Vérification avec l'identité du service :\n", run.NodeName, run.PrimaryURL, cfg.NodeName, cfg.PrimaryURL)
		cfg = run
	}
	if cfg.PrimaryURL == "" || cfg.PrimaryPin == "" {
		return unregistered(envSecondary, "status", "lancez sudo argonis setup et collez le jeton du principal")
	}
	fmt.Printf("Machine   %s\nPrincipal %s\n", cfg.NodeName, cfg.PrimaryURL)
	key, err := link.LoadOrCreateKey(cfg.NodeKey)
	if err != nil {
		return fmt.Errorf("clé de la machine (%s) : %w", cfg.NodeKey, err)
	}
	c := link.NewClient(cfg.PrimaryURL, cfg.PrimaryPin, cfg.NodeName, key)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := c.Healthz(ctx); err != nil {
		return fmt.Errorf("principal injoignable ou certificat inattendu : %w (pare-feu du port 8485 ? adresse ?)", err)
	}
	fmt.Println("  ✓ principal joignable, certificat conforme au jeton")
	if _, err := c.Missing(ctx, nil); err != nil {
		var he *link.HTTPError
		if errors.As(err, &he) && he.Code == http.StatusUnauthorized {
			return fmt.Errorf("le principal ne reconnaît pas la machine %s : %w (enregistrée sous un autre nom ? voyez la liste des machines du principal ; "+
				"sinon machine révoquée, horloge décalée, ou clé %s changée depuis l'enregistrement : relancez sudo argonis setup)", cfg.NodeName, err, cfg.NodeKey)
		}
		return err
	}
	fmt.Println("  ✓ machine reconnue par le principal")
	if cfg.Kubernetes {
		fmt.Println("Journal du secondaire : kubectl -n <espace> logs deploy/<release> ; une analyse se demande depuis le dashboard du principal (Machines, agir…).")
		return nil
	}
	fmt.Println("Pour envoyer un inventaire maintenant : sudo argonis scan ; journal du service : journalctl -u argonis-secondary")
	return nil
}

// loadSecondaryEnv charge la configuration du secondaire comme systemd la donne au service
// (deploy/systemd/argonis-secondary.service : argonis.env, puis secondary.env qui l'emporte),
// sans rien garder des fichiers d'autres services chargés avant (collector.env, web.env).
func loadSecondaryEnv(files ...string) {
	unloadEnvFiles()
	for _, f := range files {
		loadEnvFile(f)
	}
}

// secondaryUnit : le service du secondaire.
const secondaryUnit = "argonis-secondary"

// serviceEnv lit l'environnement du service du secondaire en marche (root seul) : celui avec
// lequel il parle au principal. nil s'il est arrêté ou illisible.
func serviceEnv(ctx context.Context) map[string]string {
	out, err := exec.CommandContext(ctx, "systemctl", "show", "--property=MainPID", "--value", secondaryUnit).Output()
	pid := strings.TrimSpace(string(out))
	if err != nil || pid == "" || pid == "0" {
		return nil
	}
	return readEnviron(filepath.Join("/proc", pid, "environ"))
}

// readEnviron lit un fichier environ de /proc (variables séparées par un octet nul).
func readEnviron(path string) map[string]string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, kv := range strings.Split(string(b), "\x00") {
		if k, v, ok := strings.Cut(kv, "="); ok && strings.HasPrefix(k, "ARGONIS_") {
			out[k] = v
		}
	}
	return out
}

// serviceIdentity : la configuration avec l'identité du service en marche (adresse et
// empreinte du principal, nom et clé de la machine), et si elle diffère de celle des fichiers.
func serviceIdentity(cfg config.Config, svc map[string]string) (config.Config, bool) {
	if svc == nil {
		return cfg, false
	}
	run := cfg
	for k, f := range map[string]*string{
		"ARGONIS_PRIMARY_URL": &run.PrimaryURL, "ARGONIS_PRIMARY_PIN": &run.PrimaryPin,
		"ARGONIS_NODE_NAME": &run.NodeName, "ARGONIS_NODE_KEY": &run.NodeKey,
	} {
		if v, ok := svc[k]; ok && v != "" {
			*f = v
		}
	}
	changed := run.PrimaryURL != cfg.PrimaryURL || run.PrimaryPin != cfg.PrimaryPin || run.NodeName != cfg.NodeName || run.NodeKey != cfg.NodeKey
	return run, changed
}
