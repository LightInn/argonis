// Package config lit la configuration depuis les variables d'environnement
// (fichiers EnvironmentFile des services systemd).
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/netlimit"
	"github.com/LightInn/argonis/internal/where"
)

// Config regroupe tous les réglages. Chaque processus n'utilise que les siens.
type Config struct {
	DBPath string // ARGONIS_DB

	// Collecteur (root)
	HostRoot      string        // ARGONIS_HOST_ROOT
	Docker        string        // ARGONIS_DOCKER : auto (lu dès que son socket est là, défaut hors d'un pod), true (exigé), false
	TmpDir        string        // ARGONIS_TMP_DIR
	ScanInterval  time.Duration // ARGONIS_SCAN_INTERVAL : inventaire complet
	MatchInterval time.Duration // ARGONIS_MATCH_INTERVAL : nouvelle correspondance OSV seule
	OSVURL        string        // ARGONIS_OSV_URL
	CoolifyURL    string        // ARGONIS_COOLIFY_URL
	CoolifyToken  string        // ARGONIS_COOLIFY_TOKEN ou ARGONIS_COOLIFY_TOKEN_FILE
	// CoolifyDeployToken et CoolifyDeploy : redéployer une ressource depuis Argonis, avec un
	// jeton distinct qui n'a que la permission « deploy » (ARGONIS_COOLIFY_DEPLOY_TOKEN ou
	// ARGONIS_COOLIFY_DEPLOY_TOKEN_FILE, ARGONIS_COOLIFY_DEPLOY). Désactivé par défaut.
	CoolifyDeployToken string
	CoolifyDeploy      bool
	KEVURL             string // ARGONIS_KEV_URL, "off" : désactivé
	EPSSURL            string // ARGONIS_EPSS_URL, "off" : désactivé
	NVDURL             string // ARGONIS_NVD_URL, "off" : désactivé
	EOLURL             string // ARGONIS_EOL_URL, "off" : désactivé (fins de support, endoflife.date)
	DebianURL          string // ARGONIS_DEBIAN_TRACKER_URL, "off" : désactivé (suivi de sécurité de Debian)
	UbuntuURL          string // ARGONIS_UBUNTU_TRACKER_URL, "off" : désactivé (suivi de sécurité d'Ubuntu, préfixe des fiches par CVE)
	NVDKey             string // ARGONIS_NVD_KEY ou ARGONIS_NVD_KEY_FILE : clé d'API NIST facultative
	Feeds              string // ARGONIS_FEEDS : flux RSS ou Atom de veille (une adresse par ligne ou séparées par des espaces)
	Webhooks           string // ARGONIS_WEBHOOKS : destinations des alertes
	NotifyMin          string // ARGONIS_NOTIFY_MIN : urgent (défaut), haute, moyenne
	DashboardURL       string // ARGONIS_DASHBOARD_URL : lien mis dans les alertes
	// Rapport de la semaine : un message par semaine, même quand tout va bien.
	Report        bool   // ARGONIS_REPORT : activé (défaut : oui)
	ReportDay     string // ARGONIS_REPORT_DAY : jour d'envoi (lundi… dimanche, défaut lundi)
	ReportHour    int    // ARGONIS_REPORT_HOUR : heure d'envoi (0 à 23, heure du serveur, défaut 9)
	ReportWebhook string // ARGONIS_REPORT_WEBHOOK : destination dédiée (vide : celles des alertes)
	Incus         string // ARGONIS_INCUS : VM et conteneurs Incus : auto (lus dès que le socket est là), true, false
	IncusSocket   string // ARGONIS_INCUS_SOCKET
	IncusProject  string // ARGONIS_INCUS_PROJECT (défaut : tous les projets Incus)
	Kubernetes    bool   // ARGONIS_KUBERNETES : inventaire d'un cluster (auto : détecté dans un pod)
	Proxmox       string // ARGONIS_PROXMOX : conteneurs LXC du nœud Proxmox VE (auto : /etc/pve et jeton présents, true, false)
	ProxmoxURL    string // ARGONIS_PROXMOX_URL (défaut : https://127.0.0.1:8006)
	ProxmoxToken  string // ARGONIS_PROXMOX_TOKEN ou _FILE : jeton d'API « utilisateur@royaume!nom=secret » (PVEAuditor)
	ProxmoxIgnore string // ARGONIS_PROXMOX_IGNORE : invités laissés de côté (numéros ou noms, séparés par des virgules)
	ClusterName   string // ARGONIS_CLUSTER_NAME : nom du cluster Kubernetes (défaut : empreinte de son autorité)
	ClusterNS     string // ARGONIS_CLUSTER_NAMESPACE : espace de noms de la release Helm d'Argonis (défaut : argonis)
	K3s           string // ARGONIS_K3S : pods du nœud Kubernetes de cette machine : k3s, RKE2, k0s, MicroK8s, kubeadm (auto, true, false)
	KubeIgnoreNS  string // ARGONIS_KUBE_IGNORE_NAMESPACES : espaces de noms laissés de côté (liste)
	HostCommands  string // réglage host.update_commands : « cible=commande » par ligne (pas d'environnement)
	OwnImages     string // ARGONIS_OWN_IMAGES : motifs des images que vous développez (liste)
	SelfUpdate    bool   // ARGONIS_SELF_UPDATE : `argonis update` et bouton du dashboard (faux sous Kubernetes)
	// Place : où tourne Argonis (service, conteneur, pod), décidé une fois ici ; les conseils
	// d'administration (sudo ou kubectl, systemctl ou helm) en dépendent.
	Place        where.Place
	BumpRepos    string        // ARGONIS_BUMP_REPOS : dépôts d'infrastructure à surveiller (nom=url@branche,…)
	BumpInterval time.Duration // ARGONIS_BUMP_INTERVAL : 0 = désactivé
	// Connecteur de dépôts : jeton en lecture seule (cloner, lister les PR), fréquence de la
	// synchronisation des PR (0 = désactivée) et règles de rattachement dépôt → cible.
	GitHubReadToken string // ARGONIS_GITHUB_READ_TOKEN
	// GitHubWriteToken et OpenPR : ouvrir des PR depuis Argonis (ARGONIS_GITHUB_WRITE_TOKEN,
	// ARGONIS_OPEN_PR). Désactivé par défaut ; le jeton de lecture ne sert jamais à écrire.
	GitHubWriteToken string
	OpenPR           bool
	// Forge en plus de GitHub (ARGONIS_FORGE : gitlab ou forgejo, ARGONIS_FORGE_URL,
	// ARGONIS_FORGE_TOKEN ou ARGONIS_FORGE_TOKEN_FILE) : jeton en lecture pour cloner ses dépôts.
	Forge, ForgeURL, ForgeToken string
	PRInterval                  time.Duration // ARGONIS_PR_INTERVAL
	RepoMap                     string        // ARGONIS_REPO_MAP
	// Folders et Labels : règles qui rangent les cibles en dossiers et leur donnent des
	// étiquettes (ARGONIS_FOLDERS, ARGONIS_LABELS ; voir store.ParseFleetRules).
	Folders string
	Labels  string
	// Contrôles d'intrusion (réglages intrusion.*) : lents et sobres par conception.
	IntrusionEvery    time.Duration // ARGONIS_INTRUSION_INTERVAL : 0 = désactivé
	IntrusionHour     int           // ARGONIS_INTRUSION_HOUR : heure creuse (0 à 23) de lancement
	IntrusionAlertMin string        // ARGONIS_INTRUSION_ALERT_MIN : critique, haute ou moyenne
	BumpDir           string        // ARGONIS_BUMP_DIR : où cloner les dépôts
	NotifyPatch       bool          // ARGONIS_NOTIFY_PATCH : alerter quand un correctif ou une version devient disponible (défaut : oui)
	AutoUpdate        bool          // ARGONIS_AUTO_UPDATE : installer seul les nouvelles versions
	VersionCheck      bool          // ARGONIS_VERSION_CHECK : lire chaque jour la dernière version publiée
	Sober             bool          // ARGONIS_SOBER : interface sobre (ni paysage, ni animation, ni graphique décoratif)

	// Dashboard (utilisateur sans privilèges)
	Listen string // ARGONIS_LISTEN
	// TrustedProxies : ARGONIS_TRUSTED_PROXIES, réseaux des proxys inverses (Traefik, Caddy…)
	// dont X-Forwarded-For est cru et dont les connexions ne sont pas limitées par adresse.
	TrustedProxies []netip.Prefix
	Password       string // ARGONIS_PASSWORD ou ARGONIS_PASSWORD_FILE (HTTP Basic, utilisateur "argonis") : tant qu'aucune passkey n'existe
	// PasswordFallback : ARGONIS_PASSWORD_FALLBACK, le mot de passe reste accepté malgré une passkey du domaine du dashboard.
	PasswordFallback bool

	// Lien avec les secondaires, côté principal (même processus que le dashboard)
	IngestListen string // ARGONIS_INGEST_LISTEN, vide : pas de secondaires
	PublicURL    string // ARGONIS_PUBLIC_URL : adresse du lien vue des secondaires (https://hôte:8485)
	TLSDir       string // ARGONIS_TLS_DIR

	// API des appareils appairés (application desktop), même processus et même certificat
	APIListen string // ARGONIS_API_LISTEN, vide : désactivée
	APIURL    string // ARGONIS_API_URL : adresse vue des appareils, mise dans le QR code

	// Secondaire
	NodeName   string // ARGONIS_NODE_NAME (par défaut : nom d'hôte)
	NodeKey    string // ARGONIS_NODE_KEY
	PrimaryURL string // ARGONIS_PRIMARY_URL
	PrimaryPin string // ARGONIS_PRIMARY_PIN : empreinte SHA-256 du certificat du principal
}

// FromEnv lit la configuration et applique les valeurs par défaut.
func FromEnv() (Config, error) {
	c := Config{
		DBPath:       env("ARGONIS_DB", "/var/lib/argonis/argonis.db"),
		HostRoot:     env("ARGONIS_HOST_ROOT", "/"),
		TmpDir:       env("ARGONIS_TMP_DIR", "/var/lib/argonis/tmp"),
		OSVURL:       env("ARGONIS_OSV_URL", "https://api.osv.dev"),
		CoolifyURL:   strings.TrimRight(os.Getenv("ARGONIS_COOLIFY_URL"), "/"),
		KEVURL:       os.Getenv("ARGONIS_KEV_URL"),
		EPSSURL:      os.Getenv("ARGONIS_EPSS_URL"),
		NVDURL:       os.Getenv("ARGONIS_NVD_URL"),
		EOLURL:       os.Getenv("ARGONIS_EOL_URL"),
		DebianURL:    os.Getenv("ARGONIS_DEBIAN_TRACKER_URL"),
		UbuntuURL:    os.Getenv("ARGONIS_UBUNTU_TRACKER_URL"),
		Feeds:        os.Getenv("ARGONIS_FEEDS"),
		Webhooks:     os.Getenv("ARGONIS_WEBHOOKS"),
		NotifyMin:    env("ARGONIS_NOTIFY_MIN", "urgent"),
		DashboardURL: strings.TrimRight(os.Getenv("ARGONIS_DASHBOARD_URL"), "/"),
		BumpRepos:    os.Getenv("ARGONIS_BUMP_REPOS"),
		BumpDir:      env("ARGONIS_BUMP_DIR", "/var/lib/argonis/repos"),
		Listen:       env("ARGONIS_LISTEN", "127.0.0.1:8484"),

		IngestListen: os.Getenv("ARGONIS_INGEST_LISTEN"),
		PublicURL:    strings.TrimRight(os.Getenv("ARGONIS_PUBLIC_URL"), "/"),
		TLSDir:       env("ARGONIS_TLS_DIR", "/var/lib/argonis/tls"),
		APIListen:    os.Getenv("ARGONIS_API_LISTEN"),
		APIURL:       strings.TrimRight(os.Getenv("ARGONIS_API_URL"), "/"),

		NodeName:   os.Getenv("ARGONIS_NODE_NAME"),
		NodeKey:    env("ARGONIS_NODE_KEY", "/var/lib/argonis/node.key"),
		PrimaryURL: strings.TrimRight(os.Getenv("ARGONIS_PRIMARY_URL"), "/"),
		PrimaryPin: strings.ToLower(os.Getenv("ARGONIS_PRIMARY_PIN")),
	}
	if c.NodeName == "" {
		h, _ := os.Hostname()
		c.NodeName = SanitizeNodeName(h)
	}
	var err error
	if c.TrustedProxies, err = netlimit.ParsePrefixes(os.Getenv("ARGONIS_TRUSTED_PROXIES")); err != nil {
		return c, fmt.Errorf("ARGONIS_TRUSTED_PROXIES: %w", err)
	}
	for _, step := range []func(*Config) error{parseAlerts, parseIntervals, parseConnectors, parseIntrusion, parseRuntimes, parseSecrets} {
		if err := step(&c); err != nil {
			return c, err
		}
	}
	return c, nil
}

// off désactive une fonctionnalité dont le réglage est une durée.
const off = "off"

// envBool lit un booléen, avec sa valeur par défaut.
func envBool(k string, def bool) (bool, error) {
	v, err := strconv.ParseBool(env(k, strconv.FormatBool(def)))
	if err != nil {
		return false, fmt.Errorf("%s: %w", k, err)
	}
	return v, nil
}

// envAuto lit un booléen qui accepte aussi « auto » : la valeur détectée.
func envAuto(k string, detected func() bool) (bool, error) {
	v := env(k, "auto")
	if v == "auto" {
		return detected(), nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s: %q (true, false ou auto)", k, v)
	}
	return b, nil
}

// envEvery lit une durée d'au moins `least`, ou « off » (0 : désactivé).
func envEvery(k, def string, least time.Duration, hint string) (time.Duration, error) {
	v := env(k, def)
	if v == off {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < least {
		return 0, fmt.Errorf("%s: %q (durée d'au moins %s, ou « off »)", k, v, hint)
	}
	return d, nil
}

// oneOf vérifie qu'une valeur fait partie de la liste.
func oneOf(k, v string, allowed ...string) error {
	for _, a := range allowed {
		if v == a {
			return nil
		}
	}
	return fmt.Errorf("%s: %q (%s ou %s)", k, v, strings.Join(allowed[:len(allowed)-1], ", "), allowed[len(allowed)-1])
}

func parseAlerts(c *Config) error {
	if err := oneOf("ARGONIS_NOTIFY_MIN", c.NotifyMin, "urgent", "haute", "moyenne"); err != nil {
		return err
	}
	var err error
	if c.NotifyPatch, err = envBool("ARGONIS_NOTIFY_PATCH", true); err != nil {
		return err
	}
	if c.AutoUpdate, err = envBool("ARGONIS_AUTO_UPDATE", false); err != nil {
		return err
	}
	if c.VersionCheck, err = envBool("ARGONIS_VERSION_CHECK", true); err != nil {
		return err
	}
	if c.Sober, err = envBool("ARGONIS_SOBER", false); err != nil {
		return err
	}
	return parseReport(c)
}

// Weekdays : les jours de la semaine dans l'ordre d'un calendrier français.
var Weekdays = []string{"lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche"}

// Weekday traduit un jour (« lundi ») pour le paquet time.
func Weekday(name string) (time.Weekday, bool) {
	for i, d := range Weekdays {
		if d == name {
			return time.Weekday((i + 1) % 7), true
		}
	}
	return time.Monday, false
}

func parseReport(c *Config) error {
	var err error
	if c.Report, err = envBool("ARGONIS_REPORT", true); err != nil {
		return err
	}
	c.ReportDay = env("ARGONIS_REPORT_DAY", "lundi")
	if _, ok := Weekday(c.ReportDay); !ok {
		return fmt.Errorf("ARGONIS_REPORT_DAY: %q (lundi… dimanche)", c.ReportDay)
	}
	if c.ReportHour, err = strconv.Atoi(env("ARGONIS_REPORT_HOUR", "9")); err != nil || c.ReportHour < 0 || c.ReportHour > 23 {
		return errors.New("ARGONIS_REPORT_HOUR: heure entre 0 et 23")
	}
	c.ReportWebhook = os.Getenv("ARGONIS_REPORT_WEBHOOK")
	return nil
}

func parseIntervals(c *Config) error {
	var err error
	if c.ScanInterval, err = time.ParseDuration(env("ARGONIS_SCAN_INTERVAL", "1h")); err != nil {
		return fmt.Errorf("ARGONIS_SCAN_INTERVAL: %w", err)
	}
	if c.MatchInterval, err = time.ParseDuration(env("ARGONIS_MATCH_INTERVAL", "30m")); err != nil {
		return fmt.Errorf("ARGONIS_MATCH_INTERVAL: %w", err)
	}
	if c.ScanInterval < time.Minute || c.MatchInterval < time.Minute {
		return errors.New("les intervalles doivent être d'au moins 1 minute")
	}
	if c.BumpInterval, err = envEvery("ARGONIS_BUMP_INTERVAL", "24h", time.Minute, "1 minute"); err != nil {
		return err
	}
	c.PRInterval, err = envEvery("ARGONIS_PR_INTERVAL", "1h", 5*time.Minute, "5 minutes")
	return err
}

func parseConnectors(c *Config) error {
	c.GitHubReadToken = os.Getenv("ARGONIS_GITHUB_READ_TOKEN")
	c.GitHubWriteToken = os.Getenv("ARGONIS_GITHUB_WRITE_TOKEN")
	c.Forge, c.ForgeURL = env("ARGONIS_FORGE", "aucune"), strings.TrimRight(os.Getenv("ARGONIS_FORGE_URL"), "/")
	var err error
	if c.ForgeToken, err = secret("ARGONIS_FORGE_TOKEN"); err != nil {
		return err
	}
	if err := oneOf("ARGONIS_FORGE", c.Forge, "aucune", "gitlab", "forgejo"); err != nil {
		return err
	}
	c.OpenPR = env("ARGONIS_OPEN_PR", "false") == "true"
	c.RepoMap = os.Getenv("ARGONIS_REPO_MAP")
	c.Folders, c.Labels = os.Getenv("ARGONIS_FOLDERS"), os.Getenv("ARGONIS_LABELS")
	c.OwnImages = os.Getenv("ARGONIS_OWN_IMAGES")
	c.KubeIgnoreNS = os.Getenv("ARGONIS_KUBE_IGNORE_NAMESPACES")
	c.IncusSocket, c.IncusProject = os.Getenv("ARGONIS_INCUS_SOCKET"), env("ARGONIS_INCUS_PROJECT", "")
	return nil
}

func parseIntrusion(c *Config) error {
	var err error
	if c.IntrusionEvery, err = envEvery("ARGONIS_INTRUSION_INTERVAL", "24h", time.Hour, "1 heure"); err != nil {
		return err
	}
	if c.IntrusionHour, err = strconv.Atoi(env("ARGONIS_INTRUSION_HOUR", "3")); err != nil || c.IntrusionHour < 0 || c.IntrusionHour > 23 {
		return errors.New("ARGONIS_INTRUSION_HOUR: heure entre 0 et 23")
	}
	c.IntrusionAlertMin = env("ARGONIS_INTRUSION_ALERT_MIN", "haute")
	return oneOf("ARGONIS_INTRUSION_ALERT_MIN", c.IntrusionAlertMin, "critique", "haute", "moyenne")
}

// parseRuntimes choisit les moteurs inventoriés : Docker hors d'un pod, Kubernetes dedans,
// Incus quand son socket est là. Docker et Incus en « auto » se décident à chaque analyse
// (Enabled) : installés après Argonis, ils sont lus sans le redémarrer.
func parseRuntimes(c *Config) error {
	c.Place = where.Detect()
	inPod := c.Place.InPod()
	c.Docker = Mode(env("ARGONIS_DOCKER", ModeAuto))
	if inPod {
		c.Docker = Mode(env("ARGONIS_DOCKER", ModeOff))
	}
	c.Incus = Mode(env("ARGONIS_INCUS", ModeAuto))
	if err := oneOf("ARGONIS_DOCKER", c.Docker, "auto", "true", "false"); err != nil {
		return err
	}
	if err := oneOf("ARGONIS_INCUS", c.Incus, "auto", "true", "false"); err != nil {
		return err
	}
	var err error
	if c.Kubernetes, err = envAuto("ARGONIS_KUBERNETES", func() bool { return inPod }); err != nil {
		return err
	}
	// k3s sur la machine : la détection se fait à l'ouverture des connecteurs (le chemin
	// dépend de la distribution).
	c.K3s = env("ARGONIS_K3S", "auto")
	c.ClusterName = strings.TrimSpace(os.Getenv("ARGONIS_CLUSTER_NAME"))
	c.ClusterNS = env("ARGONIS_CLUSTER_NAMESPACE", "argonis")
	c.Proxmox, c.ProxmoxURL = env("ARGONIS_PROXMOX", "auto"), env("ARGONIS_PROXMOX_URL", "https://127.0.0.1:8006")
	c.ProxmoxIgnore = os.Getenv("ARGONIS_PROXMOX_IGNORE")
	if err := oneOf("ARGONIS_PROXMOX", c.Proxmox, "auto", "true", "false"); err != nil {
		return err
	}
	if err := oneOf("ARGONIS_K3S", c.K3s, "auto", "true", "false"); err != nil {
		return err
	}
	// Dans un cluster, c'est Flux (ou Helm) qui change la version, pas l'application.
	c.SelfUpdate, err = envBool("ARGONIS_SELF_UPDATE", !c.Kubernetes)
	return err
}

func parseSecrets(c *Config) error {
	var err error
	if c.CoolifyToken, err = secret("ARGONIS_COOLIFY_TOKEN"); err != nil {
		return err
	}
	if c.CoolifyDeployToken, err = secret("ARGONIS_COOLIFY_DEPLOY_TOKEN"); err != nil {
		return err
	}
	if c.CoolifyDeploy, err = envBool("ARGONIS_COOLIFY_DEPLOY", false); err != nil {
		return err
	}
	if c.NVDKey, err = secret("ARGONIS_NVD_KEY"); err != nil {
		return err
	}
	if c.ProxmoxToken, err = secret("ARGONIS_PROXMOX_TOKEN"); err != nil {
		return err
	}
	if c.Password, err = secret("ARGONIS_PASSWORD"); err != nil {
		return err
	}
	if c.PasswordFallback, err = envBool("ARGONIS_PASSWORD_FALLBACK", false); err != nil {
		return err
	}
	if (c.CoolifyURL == "") != (c.CoolifyToken == "") {
		return errors.New("ARGONIS_COOLIFY_URL et ARGONIS_COOLIFY_TOKEN vont ensemble")
	}
	return nil
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

// secret lit NAME, ou le contenu du fichier NAME_FILE.
func secret(name string) (string, error) {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v, nil
	}
	if p := strings.TrimSpace(os.Getenv(name + "_FILE")); p != "" {
		b, err := os.ReadFile(filepath.Clean(p))
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %w", name, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return "", nil
}

// SanitizeNodeName transforme un nom d'hôte en nom de machine valide.
func SanitizeNodeName(h string) string {
	var b strings.Builder
	for _, r := range h {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	n := strings.Trim(b.String(), "-._")
	if n == "" {
		return "machine"
	}
	if len(n) > 63 {
		n = n[:63]
	}
	return n
}

// Modes d'une source détectée (ARGONIS_DOCKER, ARGONIS_INCUS, ARGONIS_K3S).
const (
	ModeAuto = "auto"  // lue dès qu'elle est là
	ModeOn   = "true"  // exigée : son absence est signalée
	ModeOff  = "false" // jamais lue
)

// Mode : la valeur d'un mode, booléens écrits autrement (1, 0, True, FALSE…, tout ce que lit
// strconv.ParseBool, comme avant auto) ramenés à true ou false.
func Mode(v string) string {
	if b, err := strconv.ParseBool(v); err == nil {
		return strconv.FormatBool(b)
	}
	return v
}

// Enabled : une source en mode mode (auto, true, false) est lue : exigée, ou présente en auto.
func Enabled(mode string, present bool) bool { return mode == ModeOn || (mode == ModeAuto && present) }

// DockerPresent : un démon Docker est annoncé (DOCKER_HOST) ou son socket est là.
func DockerPresent() bool {
	if os.Getenv("DOCKER_HOST") != "" {
		return true
	}
	_, err := os.Stat("/var/run/docker.sock")
	return err == nil
}

// IncusSocketPath : le socket de l'API Incus (ARGONIS_INCUS_SOCKET, sinon celui par défaut).
func (c Config) IncusSocketPath() string {
	return filepath.Clean(firstNonEmpty(c.IncusSocket, "/var/lib/incus/unix.socket"))
}

// IncusPresent : le socket d'Incus est là.
func (c Config) IncusPresent() bool { _, err := os.Stat(c.IncusSocketPath()); return err == nil }

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
