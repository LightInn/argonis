package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/bump"
	"github.com/LightInn/argonis/internal/collector"
	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/feeds"
	"github.com/LightInn/argonis/internal/forge"
	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/kube"
	"github.com/LightInn/argonis/internal/notify"
	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/update"

	"github.com/google/go-containerregistry/pkg/authn"
)

// sourceOff : valeur d'une adresse de source (KEV, EPSS, NVD) qui la désactive.
const sourceOff = "off"

// errNoHooks : aucune destination d'alerte n'est configurée.
var errNoHooks = errors.New("aucune destination d'alerte")

func newCollector(ctx context.Context, cfg config.Config, st *store.Store) (*collector.Collector, func(), error) {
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
	c.Reload = (&settingsReloader{base: cfg, st: st, c: c}).reload
	if err := c.Reload(ctx); err != nil {
		cleanup()
		return nil, nil, err
	}
	return c, cleanup, nil
}

// settingsReloader applique la configuration effective (environnement + réglages
// enregistrés) au collecteur, seulement quand les réglages ont changé. Des réglages
// invalides sont refusés en gardant les précédents.
type settingsReloader struct {
	base    config.Config
	st      *store.Store
	c       *collector.Collector
	cfg     config.Config // configuration effective appliquée
	last    string        // réglages bruts du dernier passage
	loaded  bool          // une configuration a déjà été appliquée
	sources string        // sources relevées au dernier passage (sourcesKey)
}

// reload applique les réglages enregistrés, puis surveille les sources de la machine.
func (r *settingsReloader) reload(ctx context.Context) error {
	if err := r.settings(ctx); err != nil {
		return err
	}
	r.watchSources(ctx)
	return nil
}

// watchSources : quand les sources de la machine changent (Docker, k3s ou Incus installés ou
// retirés, mode changé par sudo argonis setup, Coolify relié), le collecteur relit ses sources
// de machines et lance une analyse sans attendre son heure. La clé est gardée en base : un
// redémarrage après un changement de configuration le voit aussi.
func (r *settingsReloader) watchSources(ctx context.Context) {
	if r.base.Kubernetes {
		return // dans un pod : ni Docker, ni nœud, ni Incus
	}
	key := presenceKey(r.base) + fmt.Sprintf(" coolify=%t", r.c.Coolify != nil)
	if key == r.sources {
		return
	}
	if r.sources != "" { // Incus apparu ou disparu en cours de route
		r.c.Sources = machineSources(r.cfg, fleetNodes(r.st))
	}
	r.sources = key
	prev, err := r.st.Meta(ctx, store.MetaSourcesKey)
	if err != nil || prev == key {
		return
	}
	if err := r.st.SetMeta(ctx, store.MetaSourcesKey, key); err != nil {
		slog.Warn("sources de la machine", "erreur", err)
		return
	}
	if prev == "" {
		return // première vérification (installation, ou mise à jour depuis une version qui ne la faisait pas)
	}
	slog.Info("sources de la machine changées : analyse lancée", "avant", prev, "après", key)
	if err := r.st.RequestScan(ctx, collector.KindFull); err != nil {
		slog.Warn("demande d'analyse", "erreur", err)
	}
}

// settings applique les réglages enregistrés quand ils ont changé.
func (r *settingsReloader) settings(ctx context.Context) error {
	raw, err := r.st.Meta(ctx, settings.MetaKey)
	if err != nil {
		return err
	}
	if r.loaded && raw == r.last {
		return nil
	}
	cfg, err := settings.Effective(r.base, settings.Parse(raw))
	if err != nil {
		return r.refuse(raw, err)
	}
	if err := applyConfig(r.c, cfg, r.st); err != nil {
		return err
	}
	r.cfg = cfg
	// Les règles de dossiers et d'étiquettes vont dans une table lue par l'instantané.
	if err := r.st.SetFleetRules(ctx, cfg.Folders, cfg.Labels); err != nil {
		return err
	}
	// Le dashboard (autre processus, sans accès à l'environnement du collecteur) affiche
	// ce que le collecteur applique vraiment.
	b, _ := json.Marshal(settings.View(r.base, settings.Parse(raw))) // types sûrs : aucune erreur possible
	_ = r.st.SetMeta(ctx, settings.MetaView, string(b))
	if r.loaded {
		slog.Info("réglages rechargés")
	}
	r.loaded, r.last = true, raw
	return nil
}

// refuse écarte des réglages invalides : fatal au démarrage, ignorés ensuite.
func (r *settingsReloader) refuse(raw string, err error) error {
	if !r.loaded {
		return err
	}
	r.last = raw // inutile de reprotester à chaque tour
	return fmt.Errorf("réglages ignorés : %w", err)
}

// applyConfig règle le collecteur d'après la configuration effective.
func applyConfig(c *collector.Collector, cfg config.Config, st *store.Store) error {
	n, err := newNotifier(cfg, st)
	if err != nil && !errors.Is(err, errNoHooks) {
		return err
	}
	c.Notifier = n
	if c.Report, err = reportConfig(cfg); err != nil {
		return err
	}
	c.OSV = osv.NewClient(cfg.OSVURL)
	c.Coolify = coolifyClient(cfg)
	c.Sources = machineSources(cfg, fleetNodes(st))
	c.OwnImages = splitList(cfg.OwnImages)
	c.IntrusionEvery, c.IntrusionHour, c.IntrusionAlertMin = cfg.IntrusionEvery, cfg.IntrusionHour, cfg.IntrusionAlertMin
	c.IntrusionLocal = os.Getenv("KUBERNETES_SERVICE_HOST") == ""
	c.KEV, c.EPSS = cfg.KEVURL != sourceOff, cfg.EPSSURL != sourceOff
	c.Intel = intelClient(cfg)
	if n := nvdClient(cfg); n != nil {
		c.NVD, c.CPE = n, n // un seul client : scores et produits partagent le rythme du NIST
	}
	c.EOL = eolClient(cfg)
	c.Distro = debianClient(cfg)
	c.Ubuntu = ubuntuClient(cfg)
	c.FeedURLs = strings.Fields(cfg.Feeds)
	c.Feeds = feedsClient(c.FeedURLs)
	c.PatchAlerts = cfg.NotifyPatch
	c.Interval, c.ScanEvery, c.MatchEvery = cfg.ScanInterval, cfg.ScanInterval, cfg.MatchInterval
	c.AutoUpdate, c.VersionCheck = cfg.AutoUpdate, cfg.VersionCheck
	return nil
}

// reportConfig : le rapport de la semaine, vers sa destination dédiée ou celles des alertes.
// La destination dédiée remplace les destinations générales des alertes, jamais celles
// réservées à un dossier : chacune garde le rapport de son dossier.
func reportConfig(cfg config.Config) (collector.ReportConfig, error) {
	day, _ := config.Weekday(cfg.ReportDay)
	hooks, err := notify.ParseHooks(cfg.Webhooks)
	if err != nil {
		return collector.ReportConfig{}, fmt.Errorf("rapport de la semaine : %w", err)
	}
	if cfg.ReportWebhook != "" {
		own, err := notify.ParseHooks(cfg.ReportWebhook)
		if err != nil {
			return collector.ReportConfig{}, fmt.Errorf("rapport de la semaine : %w", err)
		}
		for _, h := range hooks {
			if h.Folder != "" && !slices.Contains(own, h) {
				own = append(own, h)
			}
		}
		hooks = own
	}
	return collector.ReportConfig{On: cfg.Report, Day: day, Hour: cfg.ReportHour, Hooks: hooks, Link: cfg.DashboardURL}, nil
}

// intelClient renvoie le client KEV / EPSS, ou nil quand les deux sont désactivés.
func intelClient(cfg config.Config) collector.IntelAPI {
	if cfg.KEVURL == sourceOff && cfg.EPSSURL == sourceOff {
		return nil
	}
	return intel.New(strings.TrimPrefix(cfg.KEVURL, sourceOff), strings.TrimPrefix(cfg.EPSSURL, sourceOff), version)
}

// nvdClient renvoie le client du NIST, ou nil quand il est désactivé.
func nvdClient(cfg config.Config) *intel.NVD {
	if cfg.NVDURL == sourceOff {
		return nil
	}
	return intel.NewNVD(cfg.NVDURL, cfg.NVDKey, version)
}

// ubuntuClient renvoie le client du suivi de sécurité d'Ubuntu, ou nil quand il est désactivé.
func ubuntuClient(cfg config.Config) collector.UbuntuAPI {
	if cfg.UbuntuURL == sourceOff {
		return nil
	}
	return intel.NewUbuntuTracker(cfg.UbuntuURL, version)
}

// debianClient renvoie le client du suivi de sécurité de Debian, ou nil quand il est désactivé.
func debianClient(cfg config.Config) collector.DistroAPI {
	if cfg.DebianURL == sourceOff {
		return nil
	}
	return intel.NewDebianTracker(cfg.DebianURL, version)
}

// eolClient renvoie le client des fins de support, ou nil quand il est désactivé.
func eolClient(cfg config.Config) collector.EOLAPI {
	if cfg.EOLURL == sourceOff {
		return nil
	}
	return intel.NewEOL(cfg.EOLURL, version)
}

// feedsClient renvoie le lecteur des flux de veille, ou nil sans flux.
func feedsClient(urls []string) collector.FeedAPI {
	if len(urls) == 0 {
		return nil
	}
	return feeds.New(version)
}

// newNotifier renvoie l'envoyeur d'alertes, ou errNoHooks sans destination.
func newNotifier(cfg config.Config, st *store.Store) (*notify.Notifier, error) {
	hooks, err := notify.ParseHooks(cfg.Webhooks)
	if err != nil {
		return nil, fmt.Errorf("destinations d'alerte : %w", err)
	}
	if len(hooks) == 0 {
		return nil, errNoHooks
	}
	return &notify.Notifier{Store: st, Sender: notify.NewSender(version), Hooks: hooks, Min: cfg.NotifyMin, Link: cfg.DashboardURL, Patch: cfg.NotifyPatch}, nil
}

// runNotify envoie un message de test à chaque destination configurée.
func runNotify(ctx context.Context, args []string) (err error) {
	if len(args) != 1 || args[0] != "test" {
		return errors.New("usage : sudo argonis notify test")
	}
	cfg, st, err := openStore(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, st.Close()) }()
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
	return sendTests(ctx, hooks, cfg.DashboardURL)
}

// sendTests envoie le message de test à chaque destination et compte les échecs.
func sendTests(ctx context.Context, hooks []notify.Hook, link string) error {
	s := notify.NewSender(version)
	var failed int
	for _, h := range hooks {
		if err := s.Send(ctx, h, notify.Alert{Test: true, Link: link}); err != nil {
			fmt.Printf("✗ %v\n", err)
			failed++
			continue
		}
		fmt.Printf("✓ %s\n", h.Name())
	}
	if failed > 0 {
		return fmt.Errorf("%s en échec", count(failed, "destination", "destinations"))
	}
	return nil
}

func runCollect(ctx context.Context) (err error) {
	// Le collecteur travaille par rafales sur un hôte qui héberge d'autres services : il se
	// limite à 4 cœurs et à 2 Gio avant que le ramasse-miettes ne devienne agressif.
	tuneRuntime(2<<30, 4)
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, cfg.DBPath) // un service : il attend la base sans rien dire
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, st.Close()) }()
	c, cleanup, err := newCollector(ctx, cfg, st)
	if err != nil {
		return err
	}
	defer cleanup()
	// La dernière version se lit toujours (VersionCheck la coupe) ; elle ne s'installe que
	// là où argonis update est permis.
	c.UpdateCheck = func(ctx context.Context) (string, error) { return checkUpdate(ctx, st) }
	c.DistroCheck = func(ctx context.Context, distro string) (update.Channels, error) {
		return update.FetchChannels(ctx, update.ChannelURLs[distro])
	}
	switch {
	case cfg.SelfUpdate:
		c.UpdateStart = startUpdate
		c.RestartStart = startRestart
	case cfg.Kubernetes:
		c.UpdatedBy = store.UpdatedByKubernetes
		if cfg.Place.InPod() {
			c.UpgradeCommand = cfg.Place.Upgrade("")
		}
	default:
		c.UpdatedBy = store.UpdatedByOther
	}
	c.Release = debug.FreeOSMemory
	bumper := newBumper(cfg, st)
	redeployer := &collector.Redeployer{Store: st}
	c.Reload = withBumper(c.Reload, cfg, st, bumper, redeployer)
	if err := c.Reload(ctx); err != nil {
		return err
	}
	go bumper.Loop(ctx)
	go redeployer.Loop(ctx)
	slog.Info("collecteur démarré", "version", version, "machine", c.NodeName(), "base", cfg.DBPath, "docker", cfg.Docker,
		"coolify", cfg.CoolifyURL != "", "inventaire", cfg.ScanInterval, "correspondance", cfg.MatchInterval)
	return c.Loop(ctx, cfg.ScanInterval, cfg.MatchInterval)
}

// newBumper prépare le surveillant de versions. Il existe toujours : les réglages (dépôts,
// jeton, fréquences) se changent à chaud, un dépôt peut être ajouté depuis le dashboard ou
// l'app desktop.
func newBumper(cfg config.Config, st *store.Store) *collector.Bumper {
	checker := bump.NewChecker(githubToken())
	// Registres privés (Harbor…) : identifiants de k3s/RKE2, des imagePullSecrets des pods,
	// puis ~/.docker/config.json (ou DOCKER_CONFIG).
	checker.Keychain = authn.NewMultiKeychain(bump.RegistriesKeychain(bump.RegistriesFiles...), kube.PullSecrets(), authn.DefaultKeychain)
	return &collector.Bumper{Store: st, Checker: checker, Dir: cfg.BumpDir}
}

// withBumper ajoute au rechargement des réglages celui du surveillant de versions et du
// redéploiement dans Coolify.
func withBumper(reload func(context.Context) error, base config.Config, st *store.Store, b *collector.Bumper, rd *collector.Redeployer) func(context.Context) error {
	return func(ctx context.Context) error {
		err := reload(ctx)
		// L'heure de lecture, pas celle d'Apply : un enregistrement fait entre les deux n'a pas été lu.
		readAt := time.Now()
		raw, e := st.Meta(ctx, settings.MetaKey)
		if e != nil {
			return err
		}
		eff, e := settings.Effective(base, settings.Parse(raw))
		if e != nil {
			return err
		}
		if rd != nil {
			rd.Apply(coolifyDeployer(eff))
		}
		bc, e := bumperConfig(eff)
		if e != nil {
			return fmt.Errorf("dépôts : %w", e)
		}
		bc.ReadAt = readAt
		b.Apply(ctx, bc)
		return err
	}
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
	bc := collector.BumperConfig{
		Repos: repos, Token: tok, Every: cfg.BumpInterval, PREvery: cfg.PRInterval, RepoMap: cfg.RepoMap,
		WriteToken: cfg.GitHubWriteToken, OpenPR: cfg.OpenPR,
	}
	if cfg.Forge != "aucune" && cfg.Forge != "" && cfg.ForgeURL != "" {
		bc.Forge = forge.Client{Kind: cfg.Forge, Base: cfg.ForgeURL, Token: cfg.ForgeToken, UserAgent: "argonis/" + version}
	}
	return bc, nil
}

func runScan(ctx context.Context) (err error) {
	cfg, st, err := openStore(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, st.Close()) }()
	c, cleanup, err := newCollector(ctx, cfg, st)
	if err != nil {
		return err
	}
	defer cleanup()
	c.NoResume = true // Ctrl-C arrête l'analyse ; le service ne la relance pas derrière
	if err := c.Run(ctx, collector.KindFull); err != nil {
		return err
	}
	ov, err := st.Overview(ctx)
	if err != nil {
		return err
	}
	printOverview(ov)
	return nil
}

// printOverview résume l'analyse : totaux, puis une ligne par cible.
func printOverview(ov store.Overview) {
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
}

// fleetNodes : les machines de toute la flotte, que lisent les sources de machines du
// collecteur (instances Incus, conteneurs Proxmox).
func fleetNodes(st *store.Store) collector.NodeLister {
	return func(ctx context.Context) ([]store.Node, error) { return st.Nodes(ctx, store.WholeFleet) }
}
