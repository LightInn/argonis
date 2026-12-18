// Package config lit la configuration depuis les variables d'environnement
// (fichiers EnvironmentFile des services systemd).
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config regroupe tous les réglages. Chaque processus n'utilise que les siens.
type Config struct {
	DBPath string // ARGONIS_DB

	// Collecteur (root)
	HostRoot      string        // ARGONIS_HOST_ROOT
	Docker        bool          // ARGONIS_DOCKER
	TmpDir        string        // ARGONIS_TMP_DIR
	ScanInterval  time.Duration // ARGONIS_SCAN_INTERVAL : inventaire complet
	MatchInterval time.Duration // ARGONIS_MATCH_INTERVAL : nouvelle correspondance OSV seule
	OSVURL        string        // ARGONIS_OSV_URL
	CoolifyURL    string        // ARGONIS_COOLIFY_URL
	CoolifyToken  string        // ARGONIS_COOLIFY_TOKEN ou ARGONIS_COOLIFY_TOKEN_FILE
	KEVURL        string        // ARGONIS_KEV_URL, "off" : désactivé
	EPSSURL       string        // ARGONIS_EPSS_URL, "off" : désactivé
	NVDURL        string        // ARGONIS_NVD_URL, "off" : désactivé
	NVDKey        string        // ARGONIS_NVD_KEY ou ARGONIS_NVD_KEY_FILE : clé d'API NIST facultative
	Feeds         string        // ARGONIS_FEEDS : flux RSS ou Atom de veille (une adresse par ligne ou séparées par des espaces)
	Webhooks      string        // ARGONIS_WEBHOOKS : destinations des alertes
	NotifyMin     string        // ARGONIS_NOTIFY_MIN : urgent (défaut), haute, moyenne
	DashboardURL  string        // ARGONIS_DASHBOARD_URL : lien mis dans les alertes
	Incus         bool          // ARGONIS_INCUS : inventorie les VM et conteneurs Incus (auto : socket détecté)
	IncusSocket   string        // ARGONIS_INCUS_SOCKET
	IncusProject  string        // ARGONIS_INCUS_PROJECT (défaut : tous les projets Incus)
	Kubernetes    bool          // ARGONIS_KUBERNETES : inventaire d'un cluster (auto : détecté dans un pod)
	KubeIgnoreNS  string        // ARGONIS_KUBE_IGNORE_NAMESPACES : espaces de noms laissés de côté (liste)
	HostCommands  string        // réglage host.update_commands : « cible=commande » par ligne (pas d'environnement)
	OwnImages     string        // ARGONIS_OWN_IMAGES : motifs des images que vous développez (liste)
	SelfUpdate    bool          // ARGONIS_SELF_UPDATE : `argonis update` et bouton du dashboard (faux sous Kubernetes)
	BumpRepos     string        // ARGONIS_BUMP_REPOS : dépôts d'infrastructure à surveiller (nom=url@branche,…)
	BumpInterval  time.Duration // ARGONIS_BUMP_INTERVAL : 0 = désactivé
	// Connecteur de dépôts : jeton en lecture seule (cloner, lister les PR), fréquence de la
	// synchronisation des PR (0 = désactivée) et règles de rattachement dépôt → cible.
	GitHubReadToken string // ARGONIS_GITHUB_READ_TOKEN
	// GitHubWriteToken et OpenPR : ouvrir des PR depuis Argonis (ARGONIS_GITHUB_WRITE_TOKEN,
	// ARGONIS_OPEN_PR). Désactivé par défaut ; le jeton de lecture ne sert jamais à écrire.
	GitHubWriteToken string
	OpenPR           bool
	PRInterval       time.Duration // ARGONIS_PR_INTERVAL
	RepoMap          string        // ARGONIS_REPO_MAP
	// Contrôles d'intrusion (réglages intrusion.*) : lents et sobres par conception.
	IntrusionEvery    time.Duration // ARGONIS_INTRUSION_INTERVAL : 0 = désactivé
	IntrusionHour     int           // ARGONIS_INTRUSION_HOUR : heure creuse (0 à 23) de lancement
	IntrusionAlertMin string        // ARGONIS_INTRUSION_ALERT_MIN : critique, haute ou moyenne
	BumpDir           string        // ARGONIS_BUMP_DIR : où cloner les dépôts
	NotifyPatch       bool          // ARGONIS_NOTIFY_PATCH : alerter quand un correctif ou une version devient disponible (défaut : oui)
	AutoUpdate        bool          // ARGONIS_AUTO_UPDATE : installer seul les nouvelles versions
	Sober             bool          // ARGONIS_SOBER : interface sobre (ni paysage, ni animation, ni graphique décoratif)

	// Dashboard (utilisateur sans privilèges)
	Listen   string // ARGONIS_LISTEN
	Password string // ARGONIS_PASSWORD ou ARGONIS_PASSWORD_FILE (authentification HTTP Basic, utilisateur "argonis")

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
	switch c.NotifyMin {
	case "urgent", "haute", "moyenne":
	default:
		return c, fmt.Errorf("ARGONIS_NOTIFY_MIN: %q (urgent, haute ou moyenne)", c.NotifyMin)
	}
	var err error
	if c.NotifyPatch, err = strconv.ParseBool(env("ARGONIS_NOTIFY_PATCH", "true")); err != nil {
		return c, fmt.Errorf("ARGONIS_NOTIFY_PATCH: %w", err)
	}
	if c.AutoUpdate, err = strconv.ParseBool(env("ARGONIS_AUTO_UPDATE", "false")); err != nil {
		return c, fmt.Errorf("ARGONIS_AUTO_UPDATE: %w", err)
	}
	if c.Sober, err = strconv.ParseBool(env("ARGONIS_SOBER", "false")); err != nil {
		return c, fmt.Errorf("ARGONIS_SOBER: %w", err)
	}
	if c.Docker, err = strconv.ParseBool(env("ARGONIS_DOCKER", strconv.FormatBool(os.Getenv("KUBERNETES_SERVICE_HOST") == ""))); err != nil {
		return c, fmt.Errorf("ARGONIS_DOCKER: %w", err)
	}
	if c.ScanInterval, err = time.ParseDuration(env("ARGONIS_SCAN_INTERVAL", "1h")); err != nil {
		return c, fmt.Errorf("ARGONIS_SCAN_INTERVAL: %w", err)
	}
	if c.MatchInterval, err = time.ParseDuration(env("ARGONIS_MATCH_INTERVAL", "30m")); err != nil {
		return c, fmt.Errorf("ARGONIS_MATCH_INTERVAL: %w", err)
	}
	if c.ScanInterval < time.Minute || c.MatchInterval < time.Minute {
		return c, fmt.Errorf("les intervalles doivent être d'au moins 1 minute")
	}
	if v := env("ARGONIS_BUMP_INTERVAL", "24h"); v != "off" {
		if c.BumpInterval, err = time.ParseDuration(v); err != nil || c.BumpInterval < time.Minute {
			return c, fmt.Errorf("ARGONIS_BUMP_INTERVAL: %q (durée d'au moins 1 minute, ou « off »)", v)
		}
	}
	if v := env("ARGONIS_PR_INTERVAL", "1h"); v != "off" {
		if c.PRInterval, err = time.ParseDuration(v); err != nil || c.PRInterval < 5*time.Minute {
			return c, fmt.Errorf("ARGONIS_PR_INTERVAL: %q (durée d'au moins 5 minutes, ou « off »)", v)
		}
	}
	c.GitHubReadToken = os.Getenv("ARGONIS_GITHUB_READ_TOKEN")
	c.GitHubWriteToken = os.Getenv("ARGONIS_GITHUB_WRITE_TOKEN")
	c.OpenPR = env("ARGONIS_OPEN_PR", "false") == "true"
	c.RepoMap = os.Getenv("ARGONIS_REPO_MAP")
	if v := env("ARGONIS_INTRUSION_INTERVAL", "24h"); v != "off" {
		if c.IntrusionEvery, err = time.ParseDuration(v); err != nil || c.IntrusionEvery < time.Hour {
			return c, fmt.Errorf("ARGONIS_INTRUSION_INTERVAL: %q (durée d'au moins 1 heure, ou « off »)", v)
		}
	}
	if c.IntrusionHour, err = strconv.Atoi(env("ARGONIS_INTRUSION_HOUR", "3")); err != nil || c.IntrusionHour < 0 || c.IntrusionHour > 23 {
		return c, fmt.Errorf("ARGONIS_INTRUSION_HOUR: heure entre 0 et 23")
	}
	switch c.IntrusionAlertMin = env("ARGONIS_INTRUSION_ALERT_MIN", "haute"); c.IntrusionAlertMin {
	case "critique", "haute", "moyenne":
	default:
		return c, fmt.Errorf("ARGONIS_INTRUSION_ALERT_MIN: %q (critique, haute ou moyenne)", c.IntrusionAlertMin)
	}
	c.IncusSocket, c.IncusProject = os.Getenv("ARGONIS_INCUS_SOCKET"), env("ARGONIS_INCUS_PROJECT", "")
	inc := env("ARGONIS_INCUS", "auto")
	if inc == "auto" {
		_, err := os.Stat(firstNonEmpty(c.IncusSocket, "/var/lib/incus/unix.socket"))
		inc = strconv.FormatBool(err == nil)
	}
	if c.Incus, err = strconv.ParseBool(inc); err != nil {
		return c, fmt.Errorf("ARGONIS_INCUS: %q (true, false ou auto)", inc)
	}
	c.OwnImages = os.Getenv("ARGONIS_OWN_IMAGES")
	c.KubeIgnoreNS = os.Getenv("ARGONIS_KUBE_IGNORE_NAMESPACES")
	kube := env("ARGONIS_KUBERNETES", "auto")
	if kube == "auto" {
		kube = strconv.FormatBool(os.Getenv("KUBERNETES_SERVICE_HOST") != "")
	}
	if c.Kubernetes, err = strconv.ParseBool(kube); err != nil {
		return c, fmt.Errorf("ARGONIS_KUBERNETES: %q (true, false ou auto)", kube)
	}
	// Dans un cluster, c'est Flux (ou Helm) qui change la version, pas l'application.
	if c.SelfUpdate, err = strconv.ParseBool(env("ARGONIS_SELF_UPDATE", strconv.FormatBool(!c.Kubernetes))); err != nil {
		return c, fmt.Errorf("ARGONIS_SELF_UPDATE: %w", err)
	}
	if c.CoolifyToken, err = secret("ARGONIS_COOLIFY_TOKEN"); err != nil {
		return c, err
	}
	if c.NVDKey, err = secret("ARGONIS_NVD_KEY"); err != nil {
		return c, err
	}
	if c.Password, err = secret("ARGONIS_PASSWORD"); err != nil {
		return c, err
	}
	if (c.CoolifyURL == "") != (c.CoolifyToken == "") {
		return c, fmt.Errorf("ARGONIS_COOLIFY_URL et ARGONIS_COOLIFY_TOKEN vont ensemble")
	}
	return c, nil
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
		b, err := os.ReadFile(p)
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

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
