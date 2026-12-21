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
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/github"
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
	GroupFleet      = "fleet"
)

// Groups décrit les groupes, dans l'ordre d'affichage.
var Groups = []Group{
	{GroupAlerts, "Alertes", "Où et quand Argonis prévient."},
	{GroupConnectors, "Connecteurs", "Sources de données : Coolify, OSV, KEV, EPSS, NVD, flux de veille."},
	{GroupScan, "Analyses", "Fréquence des inventaires et des corrélations."},
	{GroupUpdates, "Mises à jour", "Installation automatique des nouvelles versions."},
	{GroupFleet, "Dossiers", "Règles qui rangent les cibles en dossiers et leur posent des étiquettes."},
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
		Help: "Discord, Slack, ntfy ou JSON, préfixe facultatif discord: slack: ntfy: json:. Le menu « Pour » réserve une destination aux failles d'un dossier (sans les événements de la flotte : machines, veille, intrusion) ; « dossier=nom » après l'adresse fait de même. Les adresses contiennent un secret : elles ne sont jamais réaffichées.",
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
		Help: "Base des liens mis dans les alertes (https://argonis.exemple.fr). Sans elle, le lien pointe vers osv.dev. C'est aussi le domaine des passkeys : une passkey pour ce domaine coupe le mot de passe (ARGONIS_PASSWORD), et changer de domaine le rend valable jusqu'à une passkey pour le nouveau.",
	},

	{Key: keyCoolifyURL, Group: GroupConnectors, Label: "Coolify : adresse", Kind: Text, Help: "Vide : pas de Coolify."},
	{Key: keyCoolifyToken, Group: GroupConnectors, Label: "Coolify : jeton d'API", Kind: Secret, Secret: true, Help: "Jeton en lecture seule (permission « read »)."},
	{
		Key: keyCoolifyDeployToken, Group: GroupConnectors, Label: "Coolify : jeton de redéploiement", Kind: Secret, Secret: true,
		Help: "Facultatif. Un second jeton, avec la seule permission « deploy » (Keys & Tokens → API tokens), qui ne sert qu'à redéployer. Le jeton de lecture n'est jamais utilisé pour agir. Plus sûr dans /etc/argonis/collector.env (ARGONIS_COOLIFY_DEPLOY_TOKEN), que seul le collecteur lit : enregistré ici, il est dans la base, que le dashboard lit aussi.",
	},
	{
		Key: keyCoolifyDeploy, Group: GroupConnectors, Label: "Redéployer dans Coolify depuis Argonis", Kind: Bool,
		Help: "Désactivé par défaut. Ajoute « Redéployer dans Coolify » aux gestes d'image et de reconstruction d'une ressource Coolify : Coolify retélécharge l'image ou reconstruit, puis redémarre. C'est un geste sur la production : une application sans déploiement progressif est coupée le temps du redémarrage. Il faut un mot de passe ou une passkey : jamais pour un dashboard ouvert sans connexion ni pour une session en lecture seule. Chaque demande est notée (qui, quoi, quand, résultat), et le collecteur la revérifie contre le plan d'action avant d'agir.",
	},
	{
		Key: keyProxmoxToken, Group: GroupConnectors, Label: "Proxmox : jeton d'API", Kind: Secret, Secret: true,
		Help: "Sur un nœud Proxmox VE : jeton « utilisateur@royaume!nom=secret » avec le rôle PVEAuditor (lecture seule). Argonis inventorie alors les conteneurs LXC du nœud, et dit d'installer un secondaire dans chaque VM.",
	},
	{
		Key: keyProxmoxIgnore, Group: GroupConnectors, Label: "Proxmox : invités ignorés", Kind: Text,
		Help: "Numéros ou noms de VM et de conteneurs à laisser de côté (pare-feu, routeur, Windows…), séparés par des virgules : ni inventaire, ni rappel d'y installer un secondaire.",
	},
	{
		Key: "connectors.github_token", Group: GroupConnectors, Label: "GitHub : jeton (lecture)", Kind: Secret, Secret: true,
		Help: "Jeton en lecture seule : « Contents » et « Pull requests » en Read-only ; « Commit statuses » est facultatif (état du CI affiché sur les PR). Sert à cloner vos dépôts d'infrastructure et à lister les PR de Renovate. Il ne peut rien écrire : pour qu'Argonis ouvre des PR, voir le jeton d'écriture ci-dessous.",
	},
	{
		Key: keyGitHubWrite, Group: GroupConnectors, Label: "GitHub : jeton (écriture, pour ouvrir des PR)", Kind: Secret, Secret: true,
		Help: "Jeton distinct, à créer en « Fine-grained token » limité à vos dépôts d'infrastructure : « Contents : Read and write » (créer la branche argonis/… et y commiter la ligne de version) et « Pull requests : Read and write » (ouvrir la PR). Rien de plus : Argonis ne fusionne jamais et n'écrit jamais sur la branche principale. Sans ces droits, GitHub refuse et Argonis affiche l'erreur.",
	},
	{
		Key: keyForge, Group: GroupConnectors, Label: "Autre forge : type", Kind: Select, Options: []string{"aucune", "gitlab", "forgejo"},
		Help: "GitLab (gitlab.com ou auto-hébergé), ou Forgejo, Gitea et Codeberg (même API). Ses dépôts sont clonés et lus comme ceux de GitHub, sans le suivi des PR de Renovate.",
	},
	{Key: keyForgeURL, Group: GroupConnectors, Label: "Autre forge : adresse", Kind: Text, Example: "https://gitlab.com"},
	{
		Key: keyForgeToken, Group: GroupConnectors, Label: "Autre forge : jeton (lecture)", Kind: Secret, Secret: true,
		Help: "GitLab : read_api et read_repository. Forgejo, Gitea : repository et user en lecture. Rien de plus : Argonis ne fait que lire.",
	},
	{
		Key: keyOpenPR, Group: GroupConnectors, Label: "Ouvrir des PR depuis Argonis", Kind: Bool,
		Help: "Désactivé par défaut. Le bouton « Ouvrir la PR » est toujours visible sur les actions qui ont une version cible connue mais aucune PR (Renovate n'en a pas ouvert) ; tant que ce réglage est désactivé ou que le jeton d'écriture manque, il dit ce qui manque au lieu d'agir. Argonis ne fusionne rien : vous relisez et fusionnez.",
	},
	{
		Key: keyRepos, Group: GroupConnectors, Label: "Dépôts d'infrastructure", Kind: List, Example: "organisation/infra",
		Help: "organisation/nom, nom=adresse@branche, nom=/chemin (dossier local), ou une organisation entière, dépôts créés ensuite compris : github:organisation/*, gitlab:groupe/* ou forgejo:organisation/* (la forge des réglages). Jamais de jeton dans l'adresse.",
	},
	{
		Key: keyRepoMap, Group: GroupConnectors, Label: "Dépôts : rattachement aux cibles", Kind: List, Example: "gitops-boutique:apps/overlays/prod/=*prod*",
		Help: "Sans règle, Argonis rattache par la release Flux puis par le dossier de cluster ; une règle dépôt:chemin=cible tranche quand deux clusters partagent une image.",
	},
	{
		Key: keyPRInterval, Group: GroupConnectors, Label: "PR Renovate : fréquence", Kind: Text,
		Help: "Fréquence de lecture des PR des dépôts (au moins 5m, ex. 1h) ; off pour la couper.",
	},
	{Key: "connectors.osv_url", Group: GroupConnectors, Label: "OSV : adresse de l'API", Kind: Text},
	{Key: "connectors.kev", Group: GroupConnectors, Label: "Catalogue KEV (CISA)", Kind: Bool, Help: "Failles activement exploitées."},
	{Key: "connectors.epss", Group: GroupConnectors, Label: "Scores EPSS", Kind: Bool, Help: "Probabilité d'exploitation à 30 jours."},
	{Key: "connectors.nvd", Group: GroupConnectors, Label: "Scores NVD (NIST)", Kind: Bool, Help: "Sévérité CVSS des failles dont l'avis OSV n'a pas encore de score."},
	{Key: "connectors.eol", Group: GroupConnectors, Label: "Fins de support (endoflife.date)", Kind: Bool, Help: "Branche maintenue et dernière version des services de l'hôte (PostgreSQL, MongoDB…)."},
	{Key: "connectors.debian", Group: GroupConnectors, Label: "Suivi de sécurité Debian", Kind: Bool, Help: "Failles que Debian ne corrigera pas ou reporte (no-dsa, ignored, postponed) : rangées avec la raison de Debian."},
	{Key: "connectors.ubuntu", Group: GroupConnectors, Label: "Suivi de sécurité Ubuntu", Kind: Bool, Help: "Failles qu'Ubuntu ne corrigera pas ou reporte (ignored, deferred) : une fiche lue par faille sans correctif, au plus 200 par analyse."},
	{
		Key: keyFeeds, Group: GroupConnectors, Label: "Veille : flux RSS ou Atom", Kind: List, Example: "https://www.openwall.com/lists/oss-security/feed/",
		Help: "Les annonces qui citent un paquet ou une image installés sont signalées avant OSV.",
	},

	{
		Key: keyOwnImages, Group: GroupScan, Label: "Images développées par vous", Kind: List, Example: "harbor.exemple.fr/mon-equipe/*",
		Help: "Les images d'un registre privé comptent déjà comme les vôtres, sauf ses projets de cache (proxy, library, mirror…).",
	},
	{
		Key: keyHostCommands, Group: GroupScan, Label: "Mise à jour des machines (commandes)", Kind: List, Example: "infra=./cli.sh update host",
		Help: "machine=commande ; * vaut pour toutes les machines. Pour qui met à jour ses machines par Ansible, Terraform ou un script.",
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
		Key: keyReport, Group: GroupAlerts, Label: "Rapport de la semaine", Kind: Bool,
		Help: "Un message par semaine, même quand tout va bien : ce qui a été corrigé, ce qui reste à faire.",
	},
	{Key: keyReportDay, Group: GroupAlerts, Label: "Rapport : jour", Kind: Select, Options: config.Weekdays},
	{Key: keyReportHour, Group: GroupAlerts, Label: "Rapport : heure", Kind: Text, Help: "0 à 23, heure du serveur.", Example: "9"},
	{
		Key: keyReportHook, Group: GroupAlerts, Label: "Rapport : destination dédiée", Kind: Secret, Secret: true,
		Help: "Facultative. Vide : les destinations des alertes. Elle remplace les destinations générales ; celles réservées à un dossier reçoivent toujours le rapport de leur dossier.", Example: "https://ntfy.sh/mon-sujet",
	},
	{
		Key: "intrusion.alert_min", Group: GroupAlerts, Label: "Contrôle d'intrusion : seuil d'alerte", Kind: Select, Options: []string{"critique", "haute", "moyenne"},
		Help: "Gravité minimale d'un signal pour envoyer une alerte. « haute » : ce qui ouvre un accès (clé SSH, compte, sudoers, tâche planifiée, port ouvert).",
	},
	{Key: keyScanInterval, Group: GroupScan, Label: "Inventaire complet", Kind: Duration, Help: "Par exemple 1h, 30m. Au moins 1 minute."},
	{Key: keyMatchInterval, Group: GroupScan, Label: "Nouvelle corrélation OSV", Kind: Duration, Help: "Sans nouvel inventaire. Au moins 1 minute."},

	{
		Key: KeyAutoUpdate, Group: GroupUpdates, Label: "Installer automatiquement les nouvelles versions", Kind: Bool,
		Help: "Le collecteur installe la dernière release dès qu'elle est publiée, puis redémarre. Les secondaires suivent le principal.",
	},
	{
		Key: "updates.check", Group: GroupUpdates, Label: "Vérifier s'il existe une version plus récente", Kind: Bool,
		Help: "Le collecteur lit la dernière release officielle sur GitHub, à la même source et avec la même vérification que la mise à jour, sans rien envoyer : toutes les heures quand Argonis peut s'installer lui-même, une fois par jour sinon (Kubernetes). Hors ligne, il échoue sans bruit. C'est ce qui fait paraître « Argonis en retard ». Une fois par jour aussi, il lit les versions publiées de k3s et de RKE2 (update.k3s.io, update.rke2.io) quand un cluster en dépend : le geste de k3s ne se propose que si une version plus récente existe. Coupée, seule l'installation automatique vérifie encore, et le geste de k3s d'un cluster sans Argonis sur ses nœuds n'est plus évalué.",
	},

	{
		Key: KeyFolders, Group: GroupFleet, Label: "Dossiers : règles", Kind: List, Example: "client-a=project:shop*,node:db1*",
		Help: "dossier=motif,motif. Un motif est project:, node:, namespace:, cluster:, image: ou name: suivi d'un nom (* pour n'importe quoi), ou un nom seul (cible, Coolify ou machine). cluster: prend les pods du cluster et les machines qui en sont des nœuds. La première règle qui désigne une cible la range ; un dossier choisi sur la page Projets l'emporte.",
	},
	{
		Key: KeyLabels, Group: GroupFleet, Label: "Étiquettes : règles", Kind: List, Example: "env:prod=namespace:prod*",
		Help: "étiquette=motif,motif, mêmes motifs que les dossiers. Une cible porte toutes les étiquettes qui la désignent, plus celles choisies sur la page Projets.",
	},
	{
		Key: "display.sober", Group: GroupDisplay, Label: "Mode sobre (noir et blanc)", Kind: Bool,
		Help: "Pour tout le monde : fond noir, une seule police, ni paysage ni graphique. Seuls les chiffres et les tableaux restent.",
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
	next := maps.Clone(cur)
	if next == nil {
		next = Values{}
	}
	if err := next.change(c); err != nil {
		return nil, err
	}
	// Les réglages ensemble doivent rester cohérents.
	if _, err := Effective(base, next); err != nil {
		return nil, err
	}
	if err := st.SetMeta(ctx, MetaKey, next.Encode()); err != nil {
		return nil, err
	}
	// à la nanoseconde : le collecteur compare cette date à celle de sa dernière relecture
	_ = st.SetMeta(ctx, store.MetaSettingsAt, time.Now().UTC().Format(time.RFC3339Nano))
	st.TouchData(ctx) // les actions (commande d'un hôte) en dépendent
	return next, nil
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
	Folder  string `json:"folder,omitempty"`  // réservée aux failles d'un dossier
}

// change applique à v, dans l'ordre, retraits, ajouts, suppressions et remplacements.
func (v Values) change(c Change) error {
	for _, k := range c.Clear {
		if _, ok := Lookup(k); !ok {
			return fmt.Errorf("réglage inconnu : %q", k)
		}
		delete(v, k)
	}
	for k, add := range c.Append {
		f, err := listField(k)
		if err != nil {
			return err
		}
		if err := v.validated(f, strings.TrimSpace(v[k]+"\n"+add)); err != nil {
			return err
		}
	}
	for k, idx := range c.Drop {
		if _, err := listField(k); err != nil {
			return err
		}
		v.drop(k, idx)
	}
	return v.setAll(c.Set)
}

// listField est le champ d'une liste, la seule sorte de réglage qu'on étend ou raccourcit.
func listField(k string) (Field, error) {
	f, ok := Lookup(k)
	if !ok || f.Kind != List {
		return f, fmt.Errorf("réglage non extensible : %q", k)
	}
	return f, nil
}

// setAll remplace les valeurs données, après validation.
func (v Values) setAll(set map[string]string) error {
	for k, val := range set {
		f, ok := Lookup(k)
		if !ok {
			return fmt.Errorf("réglage inconnu : %q", k)
		}
		if err := v.validated(f, val); err != nil {
			return err
		}
	}
	return nil
}

// validated enregistre la valeur normalisée du champ, si elle est valide.
func (v Values) validated(f Field, val string) error {
	nv, err := Validate(f, val)
	if err != nil {
		return fmt.Errorf("%s : %w", f.Label, err)
	}
	v[f.Key] = nv
	return nil
}

// drop retire d'une liste les lignes dont on donne la position ; une liste vidée revient
// à la valeur de l'environnement.
func (v Values) drop(k string, idx []int) {
	var keep []string
	for i, line := range splitLines(v[k]) {
		if !slices.Contains(idx, i) {
			keep = append(keep, line)
		}
	}
	if len(keep) == 0 {
		delete(v, k)
		return
	}
	v[k] = strings.Join(keep, "\n")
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
			out = append(out, Hook{Kind: h.Kind, Host: u.Host, Managed: managed, Index: i, Folder: h.Folder})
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

// repoGroup : une organisation entière, sur GitHub, Forgejo (organisation ou compte) ou GitLab
// (groupe, sous-groupes possibles).
var repoGroup = regexp.MustCompile(`^(github|forgejo):[A-Za-z0-9_.-]+/\*$|^gitlab:[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*/\*$`)

// groupPrefixes : les préfixes d'une ligne de groupe.
var groupPrefixes = []string{prefixGitHub, prefixGitLab, prefixForgejo}

// Préfixes d'une organisation entière dans la liste des dépôts.
const (
	prefixGitHub  = "github:"
	prefixGitLab  = "gitlab:"
	prefixForgejo = "forgejo:"
)

// IsRepoGroup : la ligne désigne-t-elle une organisation entière (github:org/*, gitlab:groupe/*,
// forgejo:org/*) ?
func IsRepoGroup(l string) bool {
	return slices.ContainsFunc(groupPrefixes, func(p string) bool { return strings.HasPrefix(l, p) })
}

// validateRepoLines vérifie la liste des dépôts : nom=adresse[@branche], nom=/chemin,
// github:org/*, gitlab:groupe/* ou forgejo:org/*. « organisation/nom » ou l'adresse GitHub seule suffisent : le nom est déduit.
// Un jeton dans l'adresse est refusé : il irait dans la base et l'affichage.
func validateRepoLines(v string) (string, error) {
	var out []string
	for _, l := range splitLines(v) {
		if strings.HasPrefix(l, "#") {
			continue
		}
		l = expandRepoLine(l)
		if err := checkRepoLine(l); err != nil {
			return "", err
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n"), nil
}

// expandRepoLine complète « organisation/nom » ou une adresse GitHub sans nom en
// « nom=https://github.com/organisation/nom.git ».
func expandRepoLine(l string) string {
	if strings.Contains(l, "=") || IsRepoGroup(l) {
		return l
	}
	if o, r, ok := github.Slug(l); ok {
		return r + "=https://github.com/" + o + "/" + r + ".git"
	}
	return l
}

// checkRepoLine vérifie une ligne de la liste des dépôts.
func checkRepoLine(l string) error {
	if IsRepoGroup(l) {
		if !repoGroup.MatchString(l) {
			kind, _, _ := strings.Cut(l, ":")
			return fmt.Errorf("%q : attendu %s:organisation/*", l, kind)
		}
		return nil
	}
	name, loc, ok := strings.Cut(l, "=")
	if !ok || strings.TrimSpace(name) == "" || strings.TrimSpace(loc) == "" {
		return fmt.Errorf("%q : attendu organisation/nom (GitHub), nom=https://forge/organisation/nom.git@branche, nom=/chemin (dossier local), ou une organisation entière : github:, gitlab: ou forgejo:organisation/*", l)
	}
	if i := strings.Index(loc, "://"); i >= 0 {
		rest := loc[i+3:]
		if at := strings.Index(rest, "@"); at >= 0 && at < strings.Index(rest+"/", "/") {
			return errors.New("pas de jeton ni d'identifiant dans l'adresse d'un dépôt : utilisez le réglage « GitHub : jeton »")
		}
	}
	return nil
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

// CoolifyDeployStatus dit si Argonis peut redéployer dans Coolify : le réglage est activé, et
// l'adresse de Coolify et le jeton de redéploiement sont renseignés. Sinon, why dit quoi faire.
func CoolifyDeployStatus(cur []Current) (enabled bool, why string) {
	on, linked, tok := false, false, false
	for _, c := range cur {
		switch c.Key {
		case keyCoolifyDeploy:
			on = c.Value == "true"
		case keyCoolifyURL:
			linked = c.Value != ""
		case keyCoolifyDeployToken:
			tok = c.Set
		}
	}
	switch {
	case !on:
		return false, "le redéploiement est désactivé (Réglages, Connecteurs, « Redéployer dans Coolify depuis Argonis »)"
	case !linked:
		return false, "Coolify n'est pas relié (Réglages, Connecteurs : adresse et jeton de lecture)"
	case !tok:
		return false, "aucun jeton de redéploiement Coolify (Réglages, Connecteurs) : créez-en un avec la permission « deploy »"
	}
	return true, ""
}

// Littéraux du paquet, nommés une fois.
const (
	keyWebhooks           = "alerts.webhooks"                 // destinations des alertes
	keyReport             = "alerts.report"                   // rapport de la semaine
	keyReportDay          = "alerts.report_day"               // jour du rapport
	keyReportHour         = "alerts.report_hour"              // heure du rapport
	keyReportHook         = "alerts.report_webhook"           // destination dédiée du rapport
	keyCoolifyURL         = "connectors.coolify_url"          // adresse de Coolify
	keyCoolifyToken       = "connectors.coolify_token"        // jeton d'API de Coolify
	keyCoolifyDeploy      = "connectors.coolify_deploy"       // redéployer depuis Argonis
	keyCoolifyDeployToken = "connectors.coolify_deploy_token" // jeton de redéploiement Coolify
	keyProxmoxToken       = "connectors.proxmox_token"        //nolint:gosec // nom du réglage qui porte le jeton Proxmox, pas un secret
	keyProxmoxIgnore      = "connectors.proxmox_ignore"       // invités Proxmox laissés de côté
	keyGitHubWrite        = "connectors.github_write_token"   // jeton GitHub en écriture
	keyForge              = "connectors.forge"                // autre forge : gitlab ou forgejo
	keyForgeURL           = "connectors.forge_url"            // son adresse
	keyForgeToken         = "connectors.forge_token"          // son jeton en lecture
	keyOpenPR             = "connectors.open_pr"              // ouvrir des PR depuis Argonis
	keyPRInterval         = "connectors.pr_interval"          // fréquence de synchronisation des PR
	keyRepoMap            = "connectors.repo_map"             // rattachement des dépôts aux cibles
	keyRepos              = "connectors.repos"                // dépôts d'infrastructure
	KeyFolders            = "fleet.folders"                   // règles des dossiers (exporté : rangements proposés)
	KeyLabels             = "fleet.labels"                    // règles des étiquettes (exporté : étiquettes proposées)
	KeyAutoUpdate         = "updates.auto"                    // installation automatique (exporté : masquée sans SelfUpdate)
	keyOwnImages          = "origin.own_images"               // images développées par vous
	keyHostCommands       = "host.update_commands"            // commandes de mise à jour des machines
	keyIntrusionHour      = "intrusion.hour"                  // heure du contrôle d'intrusion
	keyIntrusionEvery     = "intrusion.interval"              // fréquence du contrôle d'intrusion
	keyScanInterval       = "scan.interval"                   // inventaire complet
	keyMatchInterval      = "scan.match_interval"             // nouvelle corrélation OSV
	keyFeeds              = "watch.feeds"                     // flux de veille
	valueOff              = "off"                             // désactivé (durées)
	sourceEnv             = "environnement"                   // valeur venue de l'environnement
)
