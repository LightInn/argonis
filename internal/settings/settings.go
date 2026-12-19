// Package settings gère les réglages modifiables depuis le dashboard et l'application
// desktop. Les variables d'environnement (ARGONIS_*) donnent les valeurs par défaut ;
// un réglage enregistré dans la base les remplace, et le collecteur le relit à chaque
// tour, sans redémarrage. Les champs sont décrits une seule fois (Fields) : le
// dashboard et l'API en tirent leurs formulaires, validations et libellés.
package settings

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/notify"
	"github.com/LightInn/argonis/internal/store"
)

// MetaKey est la clé de la table meta où les réglages sont enregistrés (JSON).
const MetaKey = "settings"

// MetaView est la clé où le collecteur publie les réglages effectifs (sans secret), pour le dashboard.
const MetaView = "settings_view"

// Groupes (onglets de la page Paramètres).
const (
	GroupAlerts     = "alerts"
	GroupConnectors = "connectors"
	GroupScan       = "scan"
	GroupUpdates    = "updates"
	GroupDisplay    = "display"
)

// Groups décrit les groupes, dans l'ordre d'affichage.
var Groups = []Group{
	{GroupAlerts, "Alertes", "Où et quand Argonis prévient."},
	{GroupConnectors, "Connecteurs", "Sources de données : Coolify, OSV, KEV, EPSS, NVD, flux de veille."},
	{GroupScan, "Analyses", "Fréquence des inventaires et des corrélations."},
	{GroupUpdates, "Mises à jour", "Installation automatique des nouvelles versions."},
	{GroupDisplay, "Interface", "Apparence du dashboard et des applications."},
}

// Group est un groupe de réglages.
type Group struct{ ID, Label, Help string }

// Types de champ.
const (
	Text     = "text"
	Secret   = "secret" // jamais renvoyé en clair
	Bool     = "bool"
	Duration = "duration"
	Select   = "select"
	List     = "list" // une valeur par ligne
)

// Field décrit un réglage.
type Field struct {
	Key     string   `json:"key"`
	Group   string   `json:"group"`
	Label   string   `json:"label"`
	Help    string   `json:"help,omitempty"`
	Kind    string   `json:"kind"`
	Options []string `json:"options,omitempty"`
	Secret  bool     `json:"secret,omitempty"` // la valeur est masquée en lecture (Secret ou List d'adresses)
	Default string   `json:"default,omitempty"`
	Example string   `json:"example,omitempty"` // exemple de saisie, pour l'interface
}

// Fields liste tous les réglages.
var Fields = []Field{
	{
		Key: keyWebhooks, Group: GroupAlerts, Label: "Destinations des alertes", Kind: List, Secret: true,
		Help: "Une adresse par ligne : Discord, Slack, ntfy ou JSON. Préfixe facultatif discord: slack: ntfy: json:. Les adresses contiennent un secret : elles ne sont jamais réaffichées.",
	},
	{
		Key: "alerts.min", Group: GroupAlerts, Label: "Seuil d'alerte", Kind: Select, Options: []string{"urgent", "haute", "moyenne"},
		Help: "Niveau de priorité minimal pour qu'une faille déclenche une alerte.",
	},
	{
		Key: "alerts.patch", Group: GroupAlerts, Label: "Alerter quand un correctif sort (obsolète)", Kind: Bool,
		Help: "Sans effet : les correctifs et les nouvelles versions vont au journal et à la page des mises à jour, jamais en message. Une faille exploitée ou exposée avec un correctif est signalée par le seuil ci-dessus, au plus une fois par jour.",
	},
	{
		Key: "alerts.dashboard_url", Group: GroupAlerts, Label: "Adresse du dashboard", Kind: Text,
		Help: "Base des liens mis dans les alertes (https://argonis.exemple.fr). Sans elle, le lien pointe vers osv.dev.",
	},

	{Key: keyCoolifyURL, Group: GroupConnectors, Label: "Coolify : adresse", Kind: Text, Help: "Vide : pas de Coolify."},
	{Key: keyCoolifyToken, Group: GroupConnectors, Label: "Coolify : jeton d'API", Kind: Secret, Secret: true, Help: "Jeton en lecture seule."},
	{
		Key: "connectors.github_token", Group: GroupConnectors, Label: "GitHub : jeton (lecture)", Kind: Secret, Secret: true,
		Help: "Jeton en lecture seule : « Contents » et « Pull requests » en Read-only ; « Commit statuses » est facultatif (état du CI affiché sur les PR). Sert à cloner vos dépôts d'infrastructure et à lister les PR de Renovate. Il ne peut rien écrire : pour qu'Argonis ouvre des PR, voir le jeton d'écriture ci-dessous.",
	},
	{
		Key: keyGitHubWrite, Group: GroupConnectors, Label: "GitHub : jeton (écriture, pour ouvrir des PR)", Kind: Secret, Secret: true,
		Help: "Jeton distinct, à créer en « Fine-grained token » limité à vos dépôts d'infrastructure : « Contents : Read and write » (créer la branche argonis/… et y commiter la ligne de version) et « Pull requests : Read and write » (ouvrir la PR). Rien de plus : Argonis ne fusionne jamais et n'écrit jamais sur la branche principale. Sans ces droits, GitHub refuse et Argonis affiche l'erreur.",
	},
	{
		Key: keyOpenPR, Group: GroupConnectors, Label: "Ouvrir des PR depuis Argonis", Kind: Bool,
		Help: "Désactivé par défaut. Le bouton « Ouvrir la PR » est toujours visible sur les actions qui ont une version cible connue mais aucune PR (Renovate n'en a pas ouvert) ; tant que ce réglage est désactivé ou que le jeton d'écriture manque, il dit ce qui manque au lieu d'agir. Argonis ne fusionne rien : vous relisez et fusionnez.",
	},
	{
		Key: keyRepos, Group: GroupConnectors, Label: "Dépôts d'infrastructure", Kind: List, Example: "infra=https://github.com/organisation/infra.git@main",
		Help: "Une ligne par dépôt : nom=https://github.com/org/depot.git@branche, ou github:org/* pour tous les dépôts non archivés d'une organisation. Argonis y retrouve le fichier qui déclare chaque image ou chart, et les PR de Renovate. Ne mettez pas le jeton dans l'adresse.",
	},
	{
		Key: keyRepoMap, Group: GroupConnectors, Label: "Dépôts : rattachement aux cibles", Kind: List, Example: "fluxcd-calebasse:apps/overlays/prod/=*prod*",
		Help: "Une ligne par règle : dépôt:préfixe-de-chemin=motif (ex. fluxcd-calebasse:apps/overlays/prod/=*prod*). Limite une déclaration aux cibles dont le nom correspond au motif, quand deux clusters partagent une image. Sans règle, Argonis rattache par la release Flux puis par le dossier de cluster.",
	},
	{
		Key: keyPRInterval, Group: GroupConnectors, Label: "PR Renovate : fréquence", Kind: Text,
		Help: "Fréquence de lecture des PR des dépôts (au moins 5m, ex. 1h) ; off pour la couper.",
	},
	{Key: "connectors.osv_url", Group: GroupConnectors, Label: "OSV : adresse de l'API", Kind: Text},
	{Key: "connectors.kev", Group: GroupConnectors, Label: "Catalogue KEV (CISA)", Kind: Bool, Help: "Failles activement exploitées."},
	{Key: "connectors.epss", Group: GroupConnectors, Label: "Scores EPSS", Kind: Bool, Help: "Probabilité d'exploitation à 30 jours."},
	{Key: "connectors.nvd", Group: GroupConnectors, Label: "Scores NVD (NIST)", Kind: Bool, Help: "Sévérité CVSS des failles dont l'avis OSV n'a pas encore de score."},
	{
		Key: keyFeeds, Group: GroupConnectors, Label: "Veille : flux RSS ou Atom", Kind: List, Example: "https://www.openwall.com/lists/oss-security/feed/",
		Help: "Une adresse par ligne (bulletins d'éditeurs, listes de diffusion publiées en flux comme oss-security). Les annonces qui citent un paquet ou une image installés sont signalées avant OSV.",
	},

	{
		Key: "origin.own_images", Group: GroupScan, Label: "Images développées par vous", Kind: List, Example: "harbor.exemple.fr/calebasse/*",
		Help: "Un motif par ligne (harbor.exemple.fr/calebasse/*). Les images d'un registre privé sont déjà comptées comme les vôtres, sauf celles des projets de cache ou de miroir (proxy, library, mirror…) : ce réglage ajoute celles que cette règle manque, par exemple le projet library de Harbor quand il contient vos images. ARGONIS_OWN_IMAGES est conservé.",
	},
	{
		Key: keyHostCommands, Group: GroupScan, Label: "Mise à jour des machines (commandes)", Kind: List, Example: "infra=./cli.sh update host",
		Help: "Une ligne par machine : nom=commande (ex. infra=./cli.sh update host). * vaut pour toutes. Sert quand vos machines se mettent à jour par Ansible, Terraform ou un script plutôt que par apt à la main.",
	},
	{
		Key: keyIntrusionEvery, Group: GroupScan, Label: "Contrôle d'intrusion : fréquence", Kind: Text,
		Help: "Par exemple 24h (au moins 1h), ou off pour le couper. Le contrôle cherche des signes d'intrusion sur chaque machine ; il est lent et sobre par conception : un fichier à la fois, à priorité minimale, sans parcourir les disques.",
	},
	{
		Key: keyIntrusionHour, Group: GroupScan, Label: "Contrôle d'intrusion : heure de lancement", Kind: Text,
		Help: "Heure creuse (0 à 23, heure du serveur) où le contrôle démarre. S'il manque cette heure, il se rattrape dès que possible.",
	},
	{
		Key: "intrusion.alert_min", Group: GroupAlerts, Label: "Contrôle d'intrusion : seuil d'alerte", Kind: Select, Options: []string{"critique", "haute", "moyenne"},
		Help: "Gravité minimale pour envoyer une alerte. Seules les règles absolues (toujours anormales : second compte root, LD_PRELOAD…) alertent, une fois par machine ; un écart à la référence reste visible dans l'onglet Intrusions, sans message.",
	},
	{Key: keyScanInterval, Group: GroupScan, Label: "Inventaire complet", Kind: Duration, Help: "Par exemple 1h, 30m. Au moins 1 minute."},
	{Key: keyMatchInterval, Group: GroupScan, Label: "Nouvelle corrélation OSV", Kind: Duration, Help: "Sans nouvel inventaire. Au moins 1 minute."},

	{
		Key: "updates.auto", Group: GroupUpdates, Label: "Installer automatiquement les nouvelles versions", Kind: Bool,
		Help: "Le collecteur installe la dernière release dès qu'elle est publiée, puis redémarre. Les secondaires suivent le principal.",
	},

	{
		Key: "display.sober", Group: GroupDisplay, Label: "Mode sobre", Kind: Bool,
		Help: "Pour tous les utilisateurs : ni paysage, ni animation, ni graphique décoratif. Les chiffres et les tableaux restent ; l'interface devient prévisible, légère et discrète. Chacun peut aussi l'activer pour son seul navigateur (⌘K, « Mode sobre »).",
	},
}

// Lookup renvoie la description d'un réglage.
func Lookup(key string) (Field, bool) {
	for _, f := range Fields {
		if f.Key == key {
			return f, true
		}
	}
	return Field{}, false
}

// Values est l'ensemble des réglages enregistrés (clé -> valeur texte).
// Un réglage absent garde la valeur de l'environnement.
type Values map[string]string

// Load lit les réglages enregistrés.
func Load(ctx context.Context, st *store.Store) (Values, error) {
	raw, err := st.Meta(ctx, MetaKey)
	if err != nil {
		return nil, err
	}
	return Parse(raw), nil
}

// Parse décode le JSON enregistré ; un contenu illisible donne des réglages vides.
func Parse(raw string) Values {
	v := Values{}
	if raw == "" {
		return v
	}
	_ = json.Unmarshal([]byte(raw), &v)
	return v
}

// Encode sérialise les réglages de façon stable.
func (v Values) Encode() string {
	b, _ := json.Marshal(v)
	return string(b)
}

// Change est une modification demandée : Set remplace, Clear revient à la valeur
// de l'environnement.
//
// Les destinations d'alerte s'additionnent à celles de l'environnement : Append en ajoute
// une, Drop retire celles dont on donne la position (Hosts[].index), Set remplace
// la liste enregistrée.
type Change struct {
	Set    map[string]string `json:"set,omitempty"`
	Clear  []string          `json:"clear,omitempty"`
	Append map[string]string `json:"append,omitempty"`
	Drop   map[string][]int  `json:"drop,omitempty"`
}

// Apply valide puis enregistre les modifications. Une erreur de validation n'enregistre rien.
func Apply(ctx context.Context, st *store.Store, base config.Config, c Change) (Values, error) {
	cur, err := Load(ctx, st)
	if err != nil {
		return nil, err
	}
	next := Values{}
	for k, v := range cur {
		next[k] = v
	}
	for _, k := range c.Clear {
		if _, ok := Lookup(k); !ok {
			return nil, fmt.Errorf("réglage inconnu : %q", k)
		}
		delete(next, k)
	}
	for k, v := range c.Append {
		f, ok := Lookup(k)
		if !ok || f.Kind != List {
			return nil, fmt.Errorf("réglage non extensible : %q", k)
		}
		nv, err := Validate(f, strings.TrimSpace(next[k]+"\n"+v))
		if err != nil {
			return nil, fmt.Errorf("%s : %w", f.Label, err)
		}
		next[k] = nv
	}
	for k, idx := range c.Drop {
		f, ok := Lookup(k)
		if !ok || f.Kind != List {
			return nil, fmt.Errorf("réglage non extensible : %q", k)
		}
		var keep []string
		for i, line := range splitLines(next[k]) {
			if !slices.Contains(idx, i) {
				keep = append(keep, line)
			}
		}
		if len(keep) == 0 {
			delete(next, k)
		} else {
			next[k] = strings.Join(keep, "\n")
		}
	}
	for k, v := range c.Set {
		f, ok := Lookup(k)
		if !ok {
			return nil, fmt.Errorf("réglage inconnu : %q", k)
		}
		nv, err := Validate(f, v)
		if err != nil {
			return nil, fmt.Errorf("%s : %w", f.Label, err)
		}
		next[k] = nv
	}
	// Les réglages ensemble doivent rester cohérents.
	if _, err := Effective(base, next); err != nil {
		return nil, err
	}
	if err := st.SetMeta(ctx, MetaKey, next.Encode()); err != nil {
		return nil, err
	}
	_ = st.SetMeta(ctx, MetaKey+"_at", time.Now().UTC().Format(time.RFC3339))
	st.TouchData(ctx) // les actions (commande d'un hôte) en dépendent
	return next, nil
}

// Validate contrôle et normalise la valeur d'un champ.
func Validate(f Field, v string) (string, error) {
	v = strings.TrimSpace(v)
	switch f.Key {
	case keyPRInterval:
		if v == valueOff {
			return v, nil
		}
		d, err := time.ParseDuration(v)
		if err != nil {
			return "", errors.New("durée illisible (exemples : 1h, 30m) ou off")
		}
		if d < 5*time.Minute {
			return "", errors.New("au moins 5 minutes")
		}
		return d.String(), nil
	case keyIntrusionEvery:
		if v == valueOff {
			return v, nil
		}
		d, err := time.ParseDuration(v)
		if err != nil {
			return "", errors.New("durée illisible (exemples : 24h, 12h) ou off")
		}
		if d < time.Hour {
			return "", errors.New("au moins 1 heure")
		}
		return d.String(), nil
	case keyIntrusionHour:
		h, err := strconv.Atoi(v)
		if err != nil || h < 0 || h > 23 {
			return "", errors.New("heure entre 0 et 23")
		}
		return strconv.Itoa(h), nil
	}
	switch f.Kind {
	case Bool:
		switch strings.ToLower(v) {
		case "true", "1", "on", "oui":
			return "true", nil
		case "false", "0", valueOff, "non", "":
			return "false", nil
		}
		return "", errors.New("oui ou non attendu")
	case Duration:
		d, err := time.ParseDuration(v)
		if err != nil {
			return "", errors.New("durée illisible (exemples : 30m, 1h)")
		}
		if d < time.Minute {
			return "", errors.New("au moins 1 minute")
		}
		return d.String(), nil
	case Select:
		for _, o := range f.Options {
			if v == o {
				return v, nil
			}
		}
		return "", fmt.Errorf("valeur parmi %s", strings.Join(f.Options, ", "))
	case List:
		if f.Key == keyWebhooks {
			hooks, err := notify.ParseHooks(v)
			if err != nil {
				return "", err
			}
			lines := make([]string, len(hooks))
			for i, h := range hooks {
				lines[i] = h.Kind + ":" + h.URL
			}
			return strings.Join(lines, "\n"), nil
		}
		if f.Key == keyRepos {
			return validateRepoLines(v)
		}
		if f.Key == keyRepoMap {
			var out []string
			for _, l := range splitLines(v) {
				if strings.HasPrefix(l, "#") {
					continue
				}
				left, glob, ok := strings.Cut(l, "=")
				repo, _, ok2 := strings.Cut(left, ":")
				if !ok || !ok2 || strings.TrimSpace(repo) == "" || strings.TrimSpace(glob) == "" {
					return "", fmt.Errorf("une règle par ligne, sous la forme dépôt:préfixe=motif : %q", l)
				}
				out = append(out, l)
			}
			return strings.Join(out, "\n"), nil
		}
		if f.Key == keyHostCommands {
			for _, l := range splitLines(v) {
				if strings.HasPrefix(l, "#") {
					continue
				}
				if t, c, ok := strings.Cut(l, "="); !ok || strings.TrimSpace(t) == "" || strings.TrimSpace(c) == "" {
					return "", fmt.Errorf("une ligne par machine, sous la forme nom=commande : %q", l)
				}
			}
			return strings.Join(splitLines(v), "\n"), nil
		}
		if f.Key == keyFeeds {
			var lines []string
			for _, l := range strings.Fields(v) {
				u, err := url.Parse(l)
				if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
					return "", fmt.Errorf("adresse http(s) attendue : %q", l)
				}
				lines = append(lines, l)
			}
			return strings.Join(lines, "\n"), nil
		}
		return v, nil
	}
	if strings.HasSuffix(f.Key, "_url") && v != "" {
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return "", errors.New("adresse http(s) attendue")
		}
		return strings.TrimRight(v, "/"), nil
	}
	if len(v) > 4096 {
		return "", errors.New("trop long")
	}
	return v, nil
}

// Effective superpose les réglages enregistrés à la configuration de l'environnement.
func Effective(base config.Config, v Values) (config.Config, error) {
	c := base
	if s, ok := v[keyWebhooks]; ok && s != "" {
		c.Webhooks = strings.TrimSpace(base.Webhooks + "\n" + s)
	}
	if s, ok := v["alerts.min"]; ok {
		c.NotifyMin = s
	}
	if s, ok := v["alerts.patch"]; ok {
		c.NotifyPatch = s == "true"
	}
	if s, ok := v["alerts.dashboard_url"]; ok {
		c.DashboardURL = s
	}
	if s, ok := v[keyCoolifyURL]; ok {
		c.CoolifyURL = s
	}
	if s, ok := v[keyCoolifyToken]; ok {
		c.CoolifyToken = s
	}
	if s, ok := v["connectors.osv_url"]; ok && s != "" {
		c.OSVURL = s
	}
	if s, ok := v["connectors.kev"]; ok {
		c.KEVURL = offIf(s)
	}
	if s, ok := v["connectors.epss"]; ok {
		c.EPSSURL = offIf(s)
	}
	if s, ok := v["connectors.nvd"]; ok {
		c.NVDURL = offIf(s)
	}
	if s, ok := v[keyFeeds]; ok && s != "" {
		c.Feeds = strings.TrimSpace(base.Feeds + "\n" + s)
	}
	if s, ok := v[keyHostCommands]; ok {
		c.HostCommands = strings.Join(splitLines(s), "\n")
	}
	if s, ok := v["origin.own_images"]; ok {
		c.OwnImages = mergePatterns(base.OwnImages, s)
	}
	if s, ok := v["connectors.github_token"]; ok {
		c.GitHubReadToken = s
	}
	if s, ok := v[keyGitHubWrite]; ok {
		c.GitHubWriteToken = s
	}
	if s, ok := v[keyOpenPR]; ok {
		c.OpenPR = s == "true"
	}
	if s, ok := v[keyRepos]; ok {
		c.BumpRepos = strings.Join(splitLines(s), "\n")
	}
	if s, ok := v[keyRepoMap]; ok {
		c.RepoMap = strings.Join(splitLines(s), "\n")
	}
	if s, ok := v[keyPRInterval]; ok {
		if s == valueOff {
			c.PRInterval = 0
		} else {
			d, err := time.ParseDuration(s)
			if err != nil || d < 5*time.Minute {
				return c, fmt.Errorf("connectors.pr_interval : durée invalide")
			}
			c.PRInterval = d
		}
	}
	if s, ok := v[keyIntrusionEvery]; ok {
		if s == valueOff {
			c.IntrusionEvery = 0
		} else {
			d, err := time.ParseDuration(s)
			if err != nil || d < time.Hour {
				return c, fmt.Errorf("intrusion.interval : durée invalide")
			}
			c.IntrusionEvery = d
		}
	}
	if s, ok := v[keyIntrusionHour]; ok {
		h, err := strconv.Atoi(s)
		if err != nil || h < 0 || h > 23 {
			return c, fmt.Errorf("intrusion.hour : heure invalide")
		}
		c.IntrusionHour = h
	}
	if s, ok := v["intrusion.alert_min"]; ok {
		c.IntrusionAlertMin = s
	}
	for key, dst := range map[string]*time.Duration{keyScanInterval: &c.ScanInterval, keyMatchInterval: &c.MatchInterval} {
		if s, ok := v[key]; ok {
			d, err := time.ParseDuration(s)
			if err != nil || d < time.Minute {
				return c, fmt.Errorf("%s : durée invalide", key)
			}
			*dst = d
		}
	}
	if s, ok := v["updates.auto"]; ok {
		c.AutoUpdate = s == "true"
	}
	if s, ok := v["display.sober"]; ok {
		c.Sober = s == "true"
	}
	if (c.CoolifyURL == "") != (c.CoolifyToken == "") {
		return c, errors.New("Coolify : l'adresse et le jeton vont ensemble")
	}
	if _, err := notify.ParseHooks(c.Webhooks); err != nil {
		return c, err
	}
	return c, nil
}

// mergePatterns réunit deux listes de motifs (virgules, points-virgules, espaces ou lignes)
// en une liste sans vide ni doublon, un motif par ligne.
func mergePatterns(a, b string) string {
	var out []string
	seen := map[string]bool{}
	for _, list := range []string{a, b} {
		for _, p := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == ' ' }) {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return strings.Join(out, "\n")
}

func offIf(s string) string {
	if s == "true" {
		return ""
	}
	return valueOff
}

// Current est la valeur d'un champ telle que l'affiche l'interface.
type Current struct {
	Field
	Value  string `json:"value,omitempty"` // vide pour un secret
	Set    bool   `json:"set"`             // une valeur est définie (secret compris)
	Source string `json:"source"`          // "réglage" ou "environnement"
	Hint   string `json:"hint,omitempty"`  // aperçu masqué d'un secret
	Hosts  []Hook `json:"hosts,omitempty"` // destinations d'alerte, sans leur secret
}

// Hook est une destination d'alerte telle qu'affichée, sans son secret.
type Hook struct {
	Kind    string `json:"kind"`
	Host    string `json:"host"`
	Managed bool   `json:"managed,omitempty"` // fixée par l'environnement du serveur, non modifiable ici
	Index   int    `json:"index"`             // position dans la liste enregistrée (pour Drop)
}

func splitLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func hooksOf(s string, managed bool) []Hook {
	var out []Hook
	for i, l := range splitLines(s) {
		hs, _ := notify.ParseHooks(l)
		for _, h := range hs {
			u, _ := url.Parse(h.URL)
			out = append(out, Hook{Kind: h.Kind, Host: u.Host, Managed: managed, Index: i})
		}
	}
	return out
}

// View présente tous les réglages avec leur valeur effective, sans jamais révéler un secret.
func View(base config.Config, v Values) []Current {
	eff, _ := Effective(base, v)
	out := make([]Current, 0, len(Fields))
	for _, f := range Fields {
		c := Current{Field: f, Source: sourceEnv}
		if _, ok := v[f.Key]; ok {
			c.Source = "réglage"
		}
		c.Value = valueOf(f.Key, eff)
		switch {
		case f.Key == keyWebhooks:
			c.Hosts = append(hooksOf(base.Webhooks, true), hooksOf(v[f.Key], false)...)
			c.Set = len(c.Hosts) > 0
			c.Value = ""
		case f.Kind == Secret: // tout secret est masqué, quel que soit son nom
			c.Set = c.Value != ""
			c.Value = ""
		default:
			c.Set = c.Value != ""
		}
		out = append(out, c)
	}
	return out
}

func valueOf(key string, c config.Config) string {
	switch key {
	case keyWebhooks:
		return c.Webhooks
	case "alerts.min":
		return c.NotifyMin
	case "alerts.patch":
		return fmt.Sprint(c.NotifyPatch)
	case "alerts.dashboard_url":
		return c.DashboardURL
	case keyCoolifyURL:
		return c.CoolifyURL
	case keyCoolifyToken:
		return c.CoolifyToken
	case "connectors.osv_url":
		return c.OSVURL
	case "connectors.kev":
		return fmt.Sprint(c.KEVURL != valueOff)
	case "connectors.epss":
		return fmt.Sprint(c.EPSSURL != valueOff)
	case "connectors.nvd":
		return fmt.Sprint(c.NVDURL != valueOff)
	case keyFeeds:
		return c.Feeds
	case keyHostCommands:
		return c.HostCommands
	case "origin.own_images":
		return mergePatterns(c.OwnImages, "")
	case "connectors.github_token":
		return c.GitHubReadToken
	case keyGitHubWrite:
		return c.GitHubWriteToken
	case keyOpenPR:
		return fmt.Sprint(c.OpenPR)
	case keyRepos:
		return maskUserinfo(c.BumpRepos)
	case keyRepoMap:
		return c.RepoMap
	case keyPRInterval:
		if c.PRInterval == 0 {
			return valueOff
		}
		return c.PRInterval.String()
	case keyIntrusionEvery:
		if c.IntrusionEvery == 0 {
			return valueOff
		}
		return c.IntrusionEvery.String()
	case keyIntrusionHour:
		return strconv.Itoa(c.IntrusionHour)
	case "intrusion.alert_min":
		return c.IntrusionAlertMin
	case keyScanInterval:
		return c.ScanInterval.String()
	case keyMatchInterval:
		return c.MatchInterval.String()
	case "updates.auto":
		return fmt.Sprint(c.AutoUpdate)
	case "display.sober":
		return fmt.Sprint(c.Sober)
	}
	return ""
}

// Merge complète la vue publiée par le collecteur (qui connaît l'environnement) avec les
// réglages enregistrés depuis, pour que le dashboard montre tout de suite ce qui vient
// d'être modifié, avant que le collecteur ait relu la base.
func Merge(published []Current, stored Values) []Current {
	own := View(config.Config{}, stored)
	byKey := map[string]Current{}
	for _, c := range own {
		byKey[c.Key] = c
	}
	pub := map[string]Current{}
	for _, c := range published {
		pub[c.Key] = c
	}
	out := make([]Current, 0, len(Fields))
	for _, f := range Fields {
		cur, ok := pub[f.Key]
		if !ok { // le collecteur n'a rien publié : valeurs par défaut du dashboard
			cur = Current{Field: f, Source: sourceEnv}
		}
		_, set := stored[f.Key]
		switch {
		case f.Key == keyWebhooks:
			var hosts []Hook
			for _, h := range cur.Hosts {
				if h.Managed {
					hosts = append(hosts, h)
				}
			}
			cur.Hosts = slices.Concat(hosts, byKey[f.Key].Hosts)
			cur.Set = len(cur.Hosts) > 0
		case set:
			cur = byKey[f.Key]
			cur.Source = "réglage"
		}
		out = append(out, cur)
	}
	return out
}

var githubGroup = regexp.MustCompile(`^github:[A-Za-z0-9_.-]+/\*$`)

// validateRepoLines vérifie la liste des dépôts : nom=adresse[@branche], nom=/chemin ou
// github:org/*. Un jeton dans l'adresse est refusé : il irait dans la base et l'affichage.
func validateRepoLines(v string) (string, error) {
	var out []string
	for _, l := range splitLines(v) {
		if strings.HasPrefix(l, "#") {
			continue
		}
		if strings.HasPrefix(l, "github:") {
			if !githubGroup.MatchString(l) {
				return "", fmt.Errorf("groupe de dépôts : github:organisation/* attendu, pas %q", l)
			}
			out = append(out, l)
			continue
		}
		name, loc, ok := strings.Cut(l, "=")
		if !ok || strings.TrimSpace(name) == "" || strings.TrimSpace(loc) == "" {
			return "", fmt.Errorf("une ligne par dépôt, sous la forme nom=adresse ou github:org/* : %q", l)
		}
		if i := strings.Index(loc, "://"); i >= 0 {
			rest := loc[i+3:]
			if at := strings.Index(rest, "@"); at >= 0 && at < strings.Index(rest+"/", "/") {
				return "", errors.New("pas de jeton ni d'identifiant dans l'adresse d'un dépôt : utilisez le réglage « GitHub : jeton »")
			}
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n"), nil
}

var userinfoRe = regexp.MustCompile(`(://)[^/@\s]+@`)

// maskUserinfo cache « utilisateur:jeton@ » dans les URL : la valeur peut venir de l'environnement
// (non validé), et ne doit jamais sortir par l'API, la page ou la vue publiée.
func maskUserinfo(s string) string { return userinfoRe.ReplaceAllString(s, "${1}***@") }

// OpenPRStatus dit si Argonis peut ouvrir des PR : le réglage est activé et le jeton d'écriture
// renseigné, d'après ce que le collecteur applique. Sinon, why explique quoi faire.
func OpenPRStatus(cur []Current) (enabled bool, why string) {
	on, tok := false, false
	for _, c := range cur {
		switch c.Key {
		case keyOpenPR:
			on = c.Value == "true"
		case keyGitHubWrite:
			tok = c.Set
		}
	}
	switch {
	case !on:
		return false, "l'ouverture de PR est désactivée (réglages, Connecteurs, « Ouvrir des PR depuis Argonis »)"
	case !tok:
		return false, "aucun jeton d'écriture GitHub (réglages, Connecteurs) : créez-en un avec Contents et Pull requests en Read and write"
	}
	return true, ""
}

// Littéraux du paquet, nommés une fois.
const (
	keyWebhooks       = "alerts.webhooks"               // destinations des alertes
	keyCoolifyURL     = "connectors.coolify_url"        // adresse de Coolify
	keyCoolifyToken   = "connectors.coolify_token"      // jeton d'API de Coolify
	keyGitHubWrite    = "connectors.github_write_token" // jeton GitHub en écriture
	keyOpenPR         = "connectors.open_pr"            // ouvrir des PR depuis Argonis
	keyPRInterval     = "connectors.pr_interval"        // fréquence de synchronisation des PR
	keyRepoMap        = "connectors.repo_map"           // rattachement des dépôts aux cibles
	keyRepos          = "connectors.repos"              // dépôts d'infrastructure
	keyHostCommands   = "host.update_commands"          // commandes de mise à jour des machines
	keyIntrusionHour  = "intrusion.hour"                // heure du contrôle d'intrusion
	keyIntrusionEvery = "intrusion.interval"            // fréquence du contrôle d'intrusion
	keyScanInterval   = "scan.interval"                 // inventaire complet
	keyMatchInterval  = "scan.match_interval"           // nouvelle corrélation OSV
	keyFeeds          = "watch.feeds"                   // flux de veille
	valueOff          = "off"                           // désactivé (durées)
	sourceEnv         = "environnement"                 // valeur venue de l'environnement
)
