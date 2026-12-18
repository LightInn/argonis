// Commande argonis : surveillance des failles de machines et de leurs conteneurs.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/LightInn/argonis/internal/bump"
	"github.com/LightInn/argonis/internal/collector"
	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/feeds"
	"github.com/LightInn/argonis/internal/ingest"
	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/kube"
	"github.com/LightInn/argonis/internal/link"
	"github.com/LightInn/argonis/internal/mcpserver"
	"github.com/LightInn/argonis/internal/notify"
	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/remote"
	"github.com/LightInn/argonis/internal/secondary"
	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/web"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	qrcode "github.com/skip2/go-qrcode"
)

// version est fixée à la compilation : -ldflags "-X main.version=…".
var version = "dev"

// secondaryOnce : sous-commande « argonis secondary once », un seul envoi au principal.
const secondaryOnce = "once"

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
  argonis notify test              message de test vers chaque destination d'alerte
  argonis mcp                      serveur MCP en lecture seule sur stdin/stdout (assistants IA)

Secondaire :
  argonis secondary join --token argonis1.… [--join https://principal:8485] [--name nom]
  argonis secondary run            inventaire et envoi au principal en boucle (root)
  argonis secondary status         vérifie le lien avec le principal (adresse, certificat, clé)
  argonis scan                     sur un secondaire : un inventaire envoyé au principal tout de suite

  argonis restart                  redémarre les services Argonis de cette machine (root)

  argonis update [--check]         met à jour vers la dernière version (root)
  argonis bump check <dépôt>       liste les mises à jour disponibles (Flux, Terraform, Ansible, Docker…)
  argonis bump apply <dépôt> [--pr]  applique les mises à jour et ouvre une demande de fusion
  argonis version

La configuration se fait par variables d'environnement (voir README).
`

func main() {
	level := slog.LevelInfo
	if os.Getenv("ARGONIS_DEBUG") != "" {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))

	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, version)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	args := os.Args[2:]
	switch os.Args[1] {
	case "setup", "install":
		err = runSetup(ctx, args)
	case "mcp":
		loadEnvFile("/etc/argonis/argonis.env")
		err = runMCP(ctx)
	case "notify":
		loadEnvFile("/etc/argonis/argonis.env")
		loadEnvFile("/etc/argonis/collector.env")
		err = runNotify(ctx, args)
	case "collect":
		if isSecondary() {
			err = errors.New("cette machine est un secondaire : elle n'a pas de collecteur, c'est le service argonis-secondary qui envoie l'inventaire au principal " +
				"(état : systemctl status argonis-secondary, journal : journalctl -u argonis-secondary ; envoi immédiat : sudo argonis scan)")
			break
		}
		err = runCollect(ctx)
	case "serve":
		err = runServe(ctx)
	case "scan":
		if isSecondary() {
			err = runSecondary(ctx, []string{secondaryOnce})
			break
		}
		err = runScan(ctx)
	case "restart":
		err = runRestart(ctx)
	case "token":
		loadEnvFile("/etc/argonis/argonis.env")
		err = runToken(ctx, args)
	case "node":
		loadEnvFile("/etc/argonis/argonis.env")
		err = runNode(ctx, args)
	case "device":
		loadEnvFile("/etc/argonis/argonis.env")
		err = runDevice(ctx, args)
	case "secondary":
		err = runSecondary(ctx, args)
	case "update":
		err = runUpdate(ctx, args)
	case "bump":
		err = runBump(ctx, args)
	case "version", "--version", "-v":
		fmt.Println(version)
	case "help", "--help", "-h":
		fmt.Printf(usage, version)
	default:
		fmt.Fprintf(os.Stderr, usage, version)
		os.Exit(2)
	}
	if err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}
}

func openStore() (config.Config, *store.Store, error) {
	cfg, err := config.FromEnv()
	if err != nil {
		return cfg, nil, err
	}
	st, err := store.Open(cfg.DBPath)
	return cfg, st, err
}

func newCollector(cfg config.Config, st *store.Store) (*collector.Collector, func(), error) {
	iv, cleanup, err := newInventorier(cfg)
	if err != nil {
		return nil, nil, err
	}
	c := &collector.Collector{
		Inventorier: iv,
		Store:       st,
		Node:        cfg.NodeName,
		Version:     version,
	}
	// Les réglages enregistrés dans la base (dashboard, application desktop) remplacent
	// l'environnement ; ils sont relus avant chaque tour, sans redémarrage.
	c.Reload = reloader(cfg, st, c)
	if err := c.Reload(context.Background()); err != nil {
		cleanup()
		return nil, nil, err
	}
	return c, cleanup, nil
}

// reloader applique la configuration effective (environnement + réglages enregistrés)
// au collecteur, seulement quand les réglages ont changé. Des réglages invalides sont
// refusés en gardant les précédents.
func reloader(base config.Config, st *store.Store, c *collector.Collector) func(context.Context) error {
	var last string
	first := true
	return func(ctx context.Context) error {
		raw, err := st.Meta(ctx, settings.MetaKey)
		if err != nil {
			return err
		}
		if !first && raw == last {
			return nil
		}
		cfg, err := settings.Effective(base, settings.Parse(raw))
		if err != nil {
			if first {
				return err
			}
			last = raw // inutile de reprotester à chaque tour
			return fmt.Errorf("réglages ignorés : %w", err)
		}
		n, err := newNotifier(cfg, st)
		if err != nil {
			return err
		}
		c.OSV = osv.NewClient(cfg.OSVURL)
		c.Coolify = coolifyClient(cfg)
		c.Sources = machineSources(cfg)
		c.OwnImages = splitList(cfg.OwnImages)
		c.IntrusionEvery, c.IntrusionHour, c.IntrusionAlertMin = cfg.IntrusionEvery, cfg.IntrusionHour, cfg.IntrusionAlertMin
		c.IntrusionLocal = os.Getenv("KUBERNETES_SERVICE_HOST") == ""
		c.KEV, c.EPSS = cfg.KEVURL != "off", cfg.EPSSURL != "off"
		c.Intel = nil
		if c.KEV || c.EPSS {
			c.Intel = intel.New(strings.TrimPrefix(cfg.KEVURL, "off"), strings.TrimPrefix(cfg.EPSSURL, "off"), version)
		}
		c.NVD = nil
		if cfg.NVDURL != "off" {
			c.NVD = intel.NewNVD(cfg.NVDURL, cfg.NVDKey, version)
		}
		c.FeedURLs = strings.Fields(cfg.Feeds)
		c.Feeds = nil
		if len(c.FeedURLs) > 0 {
			c.Feeds = feeds.New(version)
		}
		c.Notifier = n
		c.PatchAlerts = cfg.NotifyPatch
		c.Interval, c.ScanEvery, c.MatchEvery = cfg.ScanInterval, cfg.ScanInterval, cfg.MatchInterval
		c.AutoUpdate = cfg.AutoUpdate
		// Le dashboard (autre processus, sans accès à l'environnement du collecteur) affiche
		// ce que le collecteur applique vraiment.
		if b, err := json.Marshal(settings.View(base, settings.Parse(raw))); err == nil {
			_ = st.SetMeta(ctx, settings.MetaView, string(b))
		}
		if !first {
			slog.Info("réglages rechargés")
		}
		first, last = false, raw
		return nil
	}
}

func newNotifier(cfg config.Config, st *store.Store) (*notify.Notifier, error) {
	hooks, err := notify.ParseHooks(cfg.Webhooks)
	if err != nil {
		return nil, fmt.Errorf("destinations d'alerte : %w", err)
	}
	if len(hooks) == 0 {
		return nil, nil
	}
	return &notify.Notifier{Store: st, Sender: notify.NewSender(version), Hooks: hooks, Min: cfg.NotifyMin, Link: cfg.DashboardURL, Patch: cfg.NotifyPatch}, nil
}

// runNotify envoie un message de test à chaque destination configurée.
func runNotify(ctx context.Context, args []string) error {
	if len(args) != 1 || args[0] != "test" {
		return errors.New("usage : sudo argonis notify test")
	}
	cfg, st, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	stored, err := settings.Load(ctx, st)
	if err != nil {
		return err
	}
	if cfg, err = settings.Effective(cfg, stored); err != nil {
		return err
	}
	hooks, err := notify.ParseHooks(cfg.Webhooks)
	if err != nil {
		return err
	}
	if len(hooks) == 0 {
		return errors.New("aucune destination : ajoutez-en dans les Paramètres du dashboard, ou ARGONIS_WEBHOOKS dans /etc/argonis/collector.env")
	}
	s := notify.NewSender(version)
	var failed int
	for _, h := range hooks {
		if err := s.Send(ctx, h, notify.Alert{Test: true, Link: cfg.DashboardURL}); err != nil {
			fmt.Printf("✗ %v\n", err)
			failed++
			continue
		}
		fmt.Printf("✓ %s\n", h.Name())
	}
	if failed > 0 {
		return fmt.Errorf("%d destination(s) en échec", failed)
	}
	return nil
}

func runCollect(ctx context.Context) error {
	// Le collecteur travaille par rafales sur un hôte qui héberge d'autres services : il se
	// limite à 4 cœurs et à 2 Gio avant que le ramasse-miettes ne devienne agressif.
	tuneRuntime(2<<30, 4)
	cfg, st, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	c, cleanup, err := newCollector(cfg, st)
	if err != nil {
		return err
	}
	defer cleanup()
	if cfg.SelfUpdate {
		c.UpdateCheck = func(ctx context.Context) (string, error) { return checkUpdate(ctx, st) }
		c.UpdateStart = startUpdate
		c.RestartStart = startRestart
	}
	// Le surveillant de versions existe toujours : les réglages (dépôts, jeton, fréquences) se
	// changent à chaud, un dépôt peut être ajouté depuis le dashboard ou l'app desktop.
	checker := bump.NewChecker(githubToken())
	// Registres privés (Harbor…) : identifiants de k3s/RKE2, des imagePullSecrets des pods,
	// puis ~/.docker/config.json (ou DOCKER_CONFIG).
	checker.Keychain = authn.NewMultiKeychain(bump.RegistriesKeychain(bump.RegistriesFiles...), kube.PullSecrets(), authn.DefaultKeychain)
	bumper := &collector.Bumper{Store: st, Checker: checker, Dir: cfg.BumpDir}
	reload := c.Reload
	c.Reload = func(ctx context.Context) error {
		err := reload(ctx)
		if raw, e := st.Meta(ctx, settings.MetaKey); e == nil {
			if eff, e := settings.Effective(cfg, settings.Parse(raw)); e == nil {
				bc, e := bumperConfig(eff)
				if e != nil {
					return fmt.Errorf("dépôts : %w", e)
				}
				bumper.Apply(bc)
			}
		}
		return err
	}
	if err := c.Reload(ctx); err != nil {
		return err
	}
	go bumper.Loop(ctx)
	slog.Info("collecteur démarré", "version", version, "machine", c.NodeName(), "base", cfg.DBPath, "docker", cfg.Docker,
		"coolify", cfg.CoolifyURL != "", "inventaire", cfg.ScanInterval, "correspondance", cfg.MatchInterval)
	return c.Loop(ctx, cfg.ScanInterval, cfg.MatchInterval)
}

func runScan(ctx context.Context) error {
	cfg, st, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	c, cleanup, err := newCollector(cfg, st)
	if err != nil {
		return err
	}
	defer cleanup()
	if err := c.Run(ctx, collector.KindFull); err != nil {
		return err
	}
	ov, err := st.Overview(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("%d cibles, %d paquets\n", len(ov.Targets), ov.Packages)
	fmt.Printf("Failles : %d critiques, %d hautes, %d moyennes, %d basses, %d non notées (%d avec correctif)\n",
		ov.Counts.Critical, ov.Counts.High, ov.Counts.Medium, ov.Counts.Low, ov.Counts.Unknown, ov.Counts.Fixable)
	for _, t := range ov.Targets {
		name := t.Node + " / " + t.Name
		if t.CoolifyName != "" {
			name = t.Node + " / " + t.CoolifyName
		}
		fmt.Printf("  %-50s %4d paquets  C%d H%d M%d L%d\n", name, t.Packages, t.Counts.Critical, t.Counts.High, t.Counts.Medium, t.Counts.Low)
	}
	return nil
}

func runServe(ctx context.Context) error {
	tuneRuntime(512<<20, 2)
	cfg, st, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	// Le dashboard ne fait que lire presque tout le temps : l'instantané des constats est
	// gardé tant que les données ne changent pas (5 min au plus), et calculé dès le
	// démarrage pour que la première page n'attende pas.
	st.EnableReadCache(5*time.Minute, 4)
	go func() {
		if err := st.Warm(ctx); err != nil {
			slog.Warn("calcul initial des constats", "erreur", err)
		}
	}()
	if cfg.Password == "" && !isLoopback(cfg.Listen) {
		return fmt.Errorf("ARGONIS_LISTEN=%s n'est pas une adresse locale : définissez ARGONIS_PASSWORD", cfg.Listen)
	}

	join := web.JoinInfo{}
	api := web.APIInfo{}
	var ingestSrv, apiSrv *http.Server
	var cert tls.Certificate
	var pin string
	if cfg.IngestListen != "" || cfg.APIListen != "" {
		if cert, pin, err = link.LoadOrCreateCert(cfg.TLSDir); err != nil {
			return fmt.Errorf("certificat TLS: %w", err)
		}
	}
	if cfg.APIListen != "" {
		api = web.APIInfo{Enabled: true, Pin: pin, URL: apiURL(cfg), Instance: cfg.NodeName}
		apiSrv = &http.Server{
			Addr:              cfg.APIListen,
			Handler:           (&remote.Server{Store: st, Instance: cfg.NodeName, Version: version, Fallback: cfg}).Handler(),
			TLSConfig:         link.ServerTLS(cert),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       2 * time.Minute,
		}
	}
	if cfg.IngestListen != "" {
		join = web.JoinInfo{Enabled: true, Pin: pin, URL: publicURL(cfg)}
		ingestSrv = &http.Server{
			Addr:              cfg.IngestListen,
			Handler:           (&link.Server{Store: st, Version: version}).Handler(),
			TLSConfig:         link.ServerTLS(cert),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       5 * time.Minute,
			WriteTimeout:      5 * time.Minute,
			IdleTimeout:       2 * time.Minute,
		}
	}

	srv, err := web.New(st, cfg.Password, version)
	if err != nil {
		return err
	}
	srv.Fallback = cfg
	srv.Join = join
	srv.API = api
	srv.NoSelfUpdate = !cfg.SelfUpdate
	hs := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	errc := make(chan error, 3)
	go func() {
		slog.Info("dashboard démarré", "adresse", "http://"+cfg.Listen, "version", version)
		errc <- hs.ListenAndServe()
	}()
	if ingestSrv != nil {
		go func() {
			slog.Info("réception des secondaires", "adresse", cfg.IngestListen, "empreinte", join.Pin)
			errc <- ingestSrv.ListenAndServeTLS("", "")
		}()
	}
	if apiSrv != nil {
		go func() {
			slog.Info("API des appareils", "adresse", cfg.APIListen, "empreinte", pin)
			errc <- apiSrv.ListenAndServeTLS("", "")
		}()
	}
	select {
	case <-ctx.Done():
	case err := <-errc:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = hs.Shutdown(sctx)
	for _, x := range []*http.Server{ingestSrv, apiSrv} {
		if x != nil {
			_ = x.Shutdown(sctx)
		}
	}
	return nil
}

func apiURL(cfg config.Config) string {
	if cfg.APIURL != "" {
		return cfg.APIURL
	}
	_, port, err := net.SplitHostPort(cfg.APIListen)
	if err != nil {
		port = "8486"
	}
	if u, err := url.Parse(cfg.PublicURL); err == nil && u.Hostname() != "" {
		return "https://" + net.JoinHostPort(u.Hostname(), port)
	}
	return "https://ADRESSE-DU-PRINCIPAL:" + port
}

func runDevice(ctx context.Context, args []string) error {
	usage := errors.New("usage : argonis device list | argonis device pair | argonis device revoke <id>")
	if len(args) == 0 {
		return usage
	}
	cfg, st, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	switch args[0] {
	case "list":
		ds, err := st.Devices(ctx)
		if err != nil {
			return err
		}
		for _, d := range ds {
			key := "post-quantique"
			if !d.PostQuantum {
				key = "X25519"
			}
			fmt.Printf("%-24s %-30s %-9s %-15s code %s\n", d.ID, d.Name, d.Status, key, d.Verification)
		}
		return nil
	case "pair":
		if cfg.APIListen == "" {
			return errors.New("API des appareils désactivée : définissez ARGONIS_API_LISTEN dans /etc/argonis/argonis.env")
		}
		pin, err := link.ReadFingerprint(cfg.TLSDir)
		if err != nil {
			return fmt.Errorf("certificat introuvable (%v) : démarrez d'abord argonis-web", err)
		}
		code, exp, err := st.CreatePairCode(ctx)
		if err != nil {
			return err
		}
		l := remote.PairLink(apiURL(cfg), pin, code, cfg.NodeName)
		q, err := qrcode.New(l, qrcode.Low)
		if err != nil {
			return err
		}
		fmt.Println(q.ToSmallString(false))
		fmt.Printf("%s\n\nUsage unique, valable jusqu'à %s. Confirmez ensuite l'appareil dans le dashboard ou avec :\n  argonis device approve <id>\n",
			l, exp.Local().Format("15:04"))
		return nil
	case "approve", "revoke":
		if len(args) != 2 {
			return usage
		}
		status := store.DeviceApproved
		if args[0] == "revoke" {
			status = store.DeviceRevoked
		}
		if err := st.SetDeviceStatus(ctx, args[1], status); err != nil {
			return err
		}
		fmt.Printf("Appareil %s : %s.\n", args[1], status)
		return nil
	}
	return usage
}

func publicURL(cfg config.Config) string {
	if cfg.PublicURL != "" {
		return cfg.PublicURL
	}
	_, port, err := net.SplitHostPort(cfg.IngestListen)
	if err != nil {
		port = "8485"
	}
	return "https://ADRESSE-DU-PRINCIPAL:" + port
}

func runToken(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("token", flag.ExitOnError)
	ttl := fs.Duration("ttl", time.Hour, "durée de validité")
	_ = fs.Parse(args)
	cfg, st, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	if cfg.IngestListen == "" {
		return errors.New("réception des secondaires désactivée : définissez ARGONIS_INGEST_LISTEN dans /etc/argonis/argonis.env")
	}
	pin, err := link.ReadFingerprint(cfg.TLSDir)
	if err != nil {
		return fmt.Errorf("certificat introuvable (%v) : démarrez d'abord argonis-web", err)
	}
	secret, exp, err := st.CreateJoinToken(ctx, *ttl)
	if err != nil {
		return err
	}
	t := link.Token{Pin: pin, Secret: secret}
	if cfg.PublicURL != "" {
		t.URL = cfg.PublicURL
	}
	tok := t.String()
	fmt.Printf("    Jeton valable jusqu'au %s, réutilisable jusque-là :\n\n      %s\n\n", exp.Local().Format("02/01/2006 15:04"), tok)
	fmt.Printf("    Sur la machine à ajouter, lancez l'installation et collez ce jeton :\n\n      curl -fsSL %s | sudo sh\n\n", web.InstallScript)
	if cfg.PublicURL == "" {
		fmt.Printf("    ARGONIS_PUBLIC_URL n'est pas défini : l'assistant demandera l'adresse du principal (%s).\n", publicURL(cfg))
	}
	return nil
}

func runNode(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage : argonis node list | argonis node revoke <nom>")
	}
	_, st, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	switch args[0] {
	case "list":
		nodes, err := st.Nodes(ctx)
		if err != nil {
			return err
		}
		now := time.Now()
		for _, n := range nodes {
			state := "ok"
			switch {
			case n.Revoked:
				state = "révoquée"
			case n.Silent(now):
				state = "silencieuse"
			}
			seen := "jamais"
			if !n.LastSeen.IsZero() {
				seen = n.LastSeen.Local().Format("02/01 15:04")
			}
			fmt.Printf("%-30s %-10s %-12s dernier envoi %-12s %d cibles  %s\n", n.Name, n.Role, state, seen, n.Targets, n.Version)
		}
		return nil
	case "revoke":
		if len(args) != 2 {
			return errors.New("usage : argonis node revoke <nom>")
		}
		if err := st.RevokeNode(ctx, args[1]); err != nil {
			return fmt.Errorf("révocation de %s: %w", args[1], err)
		}
		fmt.Printf("%s révoquée : ses envois sont refusés et ses cibles retirées.\n", args[1])
		return nil
	}
	return errors.New("usage : argonis node list | argonis node revoke <nom>")
}

func runSecondary(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage : argonis secondary join … | argonis secondary run | argonis secondary status")
	}
	if args[0] != "join" { // lancé à la main : la configuration que systemd donnerait au service
		loadEnvFile("/etc/argonis/argonis.env")
		loadEnvFile("/etc/argonis/secondary.env")
	}
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	switch args[0] {
	case "join":
		fs := flag.NewFlagSet("secondary join", flag.ExitOnError)
		primary := fs.String("join", "", "adresse du principal, ex. https://vps1.exemple.org:8485")
		token := fs.String("token", "", "jeton donné par le principal (argonis1.…)")
		name := fs.String("name", cfg.NodeName, "nom de cette machine")
		conf := fs.String("config", "/etc/argonis/secondary.env", "fichier de configuration à écrire")
		_ = fs.Parse(args[1:])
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
	case "run", secondaryOnce:
		a, cleanup, err := newAgent(cfg)
		if err != nil {
			return err
		}
		defer cleanup()
		if args[0] == secondaryOnce {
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
		if !strings.EqualFold(strings.TrimSpace(os.Getenv("ARGONIS_FOLLOW_PRIMARY")), "false") {
			a.Follow = startUpdate
		}
		// Pilotage depuis le principal : liste fermée de tâches, venues chercher chaque minute.
		a.RemoteControl = !strings.EqualFold(strings.TrimSpace(os.Getenv("ARGONIS_REMOTE_CONTROL")), "false")
		a.Restart, a.Update = startRestart, startUpdate
		slog.Info("secondaire démarré", "version", version, "machine", cfg.NodeName, "principal", cfg.PrimaryURL, "intervalle", cfg.ScanInterval,
			"pilotage", a.RemoteControl)
		return a.Loop(ctx)
	case "status":
		return secondaryStatus(ctx, cfg)
	}
	return errors.New("usage : argonis secondary join … | argonis secondary run | argonis secondary status")
}

// newAgent prépare l'agent du secondaire à partir de sa configuration.
func newAgent(cfg config.Config) (*secondary.Agent, func(), error) {
	if cfg.PrimaryURL == "" || cfg.PrimaryPin == "" {
		return nil, nil, errors.New("secondaire non enregistré : lancez d'abord argonis secondary join (ou sudo argonis setup)")
	}
	key, err := link.LoadOrCreateKey(cfg.NodeKey)
	if err != nil {
		return nil, nil, err
	}
	iv, cleanup, err := newInventorier(cfg)
	if err != nil {
		return nil, nil, err
	}
	return &secondary.Agent{
		Inventorier: iv,
		Client:      link.NewClient(cfg.PrimaryURL, cfg.PrimaryPin, cfg.NodeName, key),
		Version:     version,
		Interval:    cfg.ScanInterval,
	}, cleanup, nil
}

// secondaryStatus vérifie, étape par étape, que ce secondaire peut parler au principal.
func secondaryStatus(ctx context.Context, cfg config.Config) error {
	if cfg.PrimaryURL == "" || cfg.PrimaryPin == "" {
		return errors.New("secondaire non enregistré : lancez sudo argonis setup et collez le jeton du principal")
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
			return fmt.Errorf("le principal ne reconnaît pas cette machine : %w (machine révoquée, horloge décalée, ou clé %s changée depuis l'enregistrement : relancez sudo argonis setup)", err, cfg.NodeKey)
		}
		return err
	}
	fmt.Println("  ✓ machine reconnue par le principal")
	fmt.Println("Pour envoyer un inventaire maintenant : sudo argonis scan ; journal du service : journalctl -u argonis-secondary")
	return nil
}

// isSecondary dit si cette machine a été installée en secondaire : configuration de
// liaison présente et pas de collecteur.
func isSecondary() bool {
	_, err := os.Stat("/etc/argonis/secondary.env")
	_, cerr := os.Stat(filepath.Join(unitDir, "argonis-collector.service"))
	return err == nil && cerr != nil
}

// loadEnvFile charge un fichier KEY=valeur pour les commandes lancées à la main,
// sans écraser les variables déjà définies.
func loadEnvFile(path string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"'`)
		if _, set := os.LookupEnv(k); !set {
			_ = os.Setenv(k, v)
		}
	}
}

// isLoopback indique si l'adresse d'écoute n'est joignable que depuis la machine.
func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// runMCP sert le protocole MCP sur l'entrée et la sortie standard, base ouverte en lecture seule.
func runMCP(ctx context.Context) error {
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	st, err := store.OpenReadOnly(cfg.DBPath)
	if err != nil {
		return fmt.Errorf("%w (lancez argonis mcp sur le principal, en root ou avec sudo -u argonis)", err)
	}
	defer st.Close()
	st.EnableReadCache(5*time.Minute, 2) // une session MCP enchaîne les questions
	return mcpserver.New(st, cfg.NodeName, version).Run(ctx, &mcp.StdioTransport{})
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

// bumperConfig traduit les réglages effectifs en configuration du surveillant de versions.
// Le jeton en lecture sert à cloner et à lister les PR ; à défaut, l'ancien jeton unique.
func bumperConfig(cfg config.Config) (collector.BumperConfig, error) {
	repos, err := collector.ParseBumpRepos(cfg.BumpRepos)
	if err != nil {
		return collector.BumperConfig{}, err
	}
	tok := cfg.GitHubReadToken
	if tok == "" {
		tok = githubToken()
	}
	return collector.BumperConfig{Repos: repos, Token: tok, Every: cfg.BumpInterval, PREvery: cfg.PRInterval, RepoMap: cfg.RepoMap,
		WriteToken: cfg.GitHubWriteToken, OpenPR: cfg.OpenPR}, nil
}
