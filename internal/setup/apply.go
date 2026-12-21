// Package setup installe et configure Argonis sur une machine : questions de
// l'assistant (wizard.go), détection de l'existant (detect.go) et mise en place des
// fichiers et services systemd (ce fichier).
package setup

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/LightInn/argonis/deploy/systemd"
)

// Rôles possibles d'une machine.
const (
	Primary   = "primary"
	Secondary = "secondary"
)

// Ports par défaut.
const (
	DashboardPort = "8484"
	IngestPort    = "8485"
	APIPort       = "8486"
)

// Plan décrit ce que l'installation doit faire. Il est rempli par l'assistant ou
// par les options de la ligne de commande.
type Plan struct {
	Role string
	Keep bool // garder la configuration existante (simple mise à jour)

	NodeName string
	// Docker : valeur d'ARGONIS_DOCKER : auto (lu dès qu'il est là), true, false. DockerSet :
	// l'assistant a posé la question ; en gardant la configuration, c'est la seule valeur
	// réécrite.
	Docker    string
	DockerSet bool

	// Principal
	CoolifyURL   string
	CoolifyToken string
	Listen       string // adresse du dashboard
	Password     string // obligatoire si Listen n'est pas en local
	DashboardURL string // adresse HTTPS du dashboard derrière un proxy (domaine des passkeys)
	Trusted      string // ARGONIS_TRUSTED_PROXIES : réseau du proxy, s'il n'est pas sur la machine
	Address      string // IP ou nom de cette machine vu des autres
	Ingest       bool   // accueillir des secondaires
	API          bool   // application desktop
	Webhooks     string // destinations des alertes
	NotifyMin    string // seuil des alertes

	// Secondaire
	JoinToken string
	JoinURL   string // seulement pour un ancien jeton sans adresse
}

// PublicURL est l'adresse du lien que les secondaires utilisent.
func (p Plan) PublicURL() string { return "https://" + hostPort(p.Address, IngestPort) }

// APIURL est l'adresse mise dans le QR code d'appairage.
func (p Plan) APIURL() string { return "https://" + hostPort(p.Address, APIPort) }

func hostPort(host, port string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") { // IPv6
		host = "[" + host + "]"
	}
	return host + ":" + port
}

// Validate vérifie la cohérence du plan avant d'écrire quoi que ce soit.
func (p Plan) Validate() error {
	if p.Role != Primary && p.Role != Secondary {
		return fmt.Errorf("rôle inconnu : %q", p.Role)
	}
	if p.Keep {
		return nil
	}
	if !ValidNodeName(p.NodeName) {
		return fmt.Errorf("nom de machine invalide : %q (lettres, chiffres, . _ -)", p.NodeName)
	}
	for _, v := range []string{p.CoolifyURL, p.CoolifyToken, p.Password, p.Address, p.JoinToken, p.JoinURL, p.Listen, p.Webhooks, p.DashboardURL, p.Trusted} {
		if strings.ContainsAny(v, "\n\r\"'") {
			return errors.New("valeur invalide : retours à la ligne et guillemets interdits")
		}
	}
	if p.Role == Secondary {
		if p.JoinToken == "" {
			return errors.New("jeton d'ajout manquant (donné par le principal : argonis token)")
		}
		return nil
	}
	return p.validatePrimary()
}

// validatePrimary vérifie ce que seul un principal configure : Coolify, dashboard, ports ouverts.
func (p Plan) validatePrimary() error {
	if p.CoolifyURL != "" && !strings.HasPrefix(p.CoolifyURL, "http://") && !strings.HasPrefix(p.CoolifyURL, "https://") {
		return fmt.Errorf("adresse Coolify invalide : %q", p.CoolifyURL)
	}
	if p.CoolifyURL != "" && p.CoolifyToken == "" {
		return errors.New("jeton Coolify manquant")
	}
	// Derrière le proxy de Coolify, l'écoute sur le réseau Docker n'est pas joignable d'Internet :
	// sans mot de passe, le dashboard est fermé jusqu'à la première passkey (code sur le serveur).
	behindDocker := p.DashboardURL != "" && strings.HasPrefix(p.Listen, DockerHost+":")
	if !strings.HasPrefix(p.Listen, "127.0.0.1:") && !strings.HasPrefix(p.Listen, "[::1]:") && !behindDocker && p.Password == "" {
		return errors.New("un dashboard accessible sur le réseau exige un mot de passe")
	}
	if (p.Ingest || p.API) && p.Address == "" {
		return errors.New("adresse de cette machine manquante")
	}
	return nil
}

// Sys regroupe les accès au système, remplacés dans les tests.
type Sys struct {
	Root  string                                                       // "/" en production
	Run   func(ctx context.Context, name string, args ...string) error // commande système
	Chown func(path, owner, group string) error                        // nil : propriétaires inchangés
	Join  func(ctx context.Context, url, token, name, keyPath, configPath string) error
	Out   io.Writer
	Wait  time.Duration // pause entre collecteur et dashboard
}

func (s Sys) path(p string) string { return filepath.Join(s.Root, p) }

func (s Sys) say(format string, a ...any) { _, _ = fmt.Fprintf(s.Out, "  ✓ "+format+"\n", a...) }

// Apply installe Argonis selon le plan.
func Apply(ctx context.Context, sys Sys, p Plan) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if p.Role == Secondary {
		return applySecondary(ctx, sys, p)
	}
	return applyPrimary(ctx, sys, p)
}

func applyPrimary(ctx context.Context, sys Sys, p Plan) error {
	if err := sys.primaryDirs(ctx); err != nil {
		return err
	}
	for _, f := range primaryEnv(p) {
		if err := sys.writeEnv(f, p.Keep); err != nil {
			return err
		}
	}
	if err := sys.keepDocker(p, envFileMain, "collector.env"); err != nil {
		return err
	}
	if err := sys.disable(ctx, "argonis-secondary.service"); err != nil {
		return err
	}
	return sys.startPrimary(ctx)
}

// primaryDirs crée l'utilisateur argonis et les dossiers du principal.
func (s Sys) primaryDirs(ctx context.Context) error {
	if s.Run(ctx, "id", "argonis") != nil {
		if err := s.Run(ctx, "useradd", "--system", "--no-create-home", "--home-dir", "/var/lib/argonis",
			"--shell", "/usr/sbin/nologin", "argonis"); err != nil {
			return fmt.Errorf("création de l'utilisateur argonis : %w", err)
		}
		s.say("utilisateur système argonis créé")
	}
	// Données : groupe argonis, bit setgid pour que la base créée par root reste partagée.
	if err := s.mkdir("/var/lib/argonis", os.ModeSetgid|0o770, "argonis"); err != nil {
		return err
	}
	if err := s.mkdir("/var/lib/argonis/tmp", 0o700, rootUser); err != nil {
		return err
	}
	return s.mkdir("/etc/argonis", 0o755, rootUser)
}

// primaryEnv décrit les fichiers d'environnement du principal : commun, collecteur (secrets
// de Coolify et des alertes, root seul), dashboard (mot de passe, groupe argonis).
func primaryEnv(p Plan) []envFile {
	listenIngest, listenAPI, publicURL, apiURL := "", "", "", ""
	if p.Ingest {
		listenIngest, publicURL = "0.0.0.0:"+IngestPort, p.PublicURL()
	}
	if p.API {
		listenAPI, apiURL = "0.0.0.0:"+APIPort, p.APIURL()
	}
	return []envFile{
		{envFileMain, 0o644, rootUser, map[string]string{
			"ARGONIS_NODE_NAME":     p.NodeName,
			"ARGONIS_LISTEN":        p.Listen,
			envDocker:               p.Docker,
			"ARGONIS_INGEST_LISTEN": listenIngest,
			"ARGONIS_PUBLIC_URL":    publicURL,
			"ARGONIS_API_LISTEN":    listenAPI,
			"ARGONIS_API_URL":       apiURL,
		}},
		{"collector.env", 0o600, rootUser, map[string]string{
			"ARGONIS_DASHBOARD_URL": p.DashboardURL,
			"ARGONIS_COOLIFY_URL":   strings.TrimRight(p.CoolifyURL, "/"),
			"ARGONIS_COOLIFY_TOKEN": p.CoolifyToken,
			envDocker:               p.Docker,
			"ARGONIS_WEBHOOKS":      p.Webhooks,
			"ARGONIS_NOTIFY_MIN":    first(p.NotifyMin, "urgent"),
		}},
		{"web.env", 0o640, "argonis", map[string]string{
			"ARGONIS_PASSWORD":        p.Password,
			"ARGONIS_TRUSTED_PROXIES": p.Trusted,
		}},
	}
}

// startPrimary installe, active et démarre le collecteur puis le dashboard.
func (s Sys) startPrimary(ctx context.Context) error {
	units := []string{"argonis-collector.service", "argonis-web.service"}
	if err := s.installUnits(ctx, units...); err != nil {
		return err
	}
	if err := s.Run(ctx, "systemctl", "enable", "--quiet", units[0], units[1]); err != nil {
		return err
	}
	if err := s.Run(ctx, "systemctl", "restart", units[0]); err != nil {
		return fmt.Errorf("démarrage du collecteur : %w (journalctl -u argonis-collector)", err)
	}
	time.Sleep(s.Wait) // le collecteur crée la base avant que le dashboard ne l'ouvre
	if err := s.Run(ctx, "systemctl", "restart", units[1]); err != nil {
		return fmt.Errorf("démarrage du dashboard : %w (journalctl -u argonis-web)", err)
	}
	s.say("services argonis-collector et argonis-web démarrés")
	return nil
}

func applySecondary(ctx context.Context, sys Sys, p Plan) error {
	// Ni utilisateur dédié ni base : le secondaire tourne en root et n'ouvre aucun port.
	if err := sys.mkdir("/var/lib/argonis", 0o700, rootUser); err != nil {
		return err
	}
	if err := sys.mkdir("/var/lib/argonis/tmp", 0o700, rootUser); err != nil {
		return err
	}
	if err := sys.mkdir("/etc/argonis", 0o755, rootUser); err != nil {
		return err
	}
	if err := sys.writeEnv(envFile{envFileMain, 0o644, rootUser, map[string]string{
		"ARGONIS_NODE_NAME": p.NodeName,
		envDocker:           p.Docker,
	}}, p.Keep); err != nil {
		return err
	}
	if err := sys.keepDocker(p, envFileMain); err != nil {
		return err
	}
	if err := sys.register(ctx, p); err != nil {
		return err
	}
	for _, u := range []string{"argonis-collector.service", "argonis-web.service"} {
		if err := sys.disable(ctx, u); err != nil {
			return err
		}
	}
	const unit = "argonis-secondary.service"
	if err := sys.installUnits(ctx, unit); err != nil {
		return err
	}
	if err := sys.Run(ctx, "systemctl", "enable", "--quiet", unit); err != nil {
		return err
	}
	if err := sys.Run(ctx, "systemctl", "restart", unit); err != nil {
		return fmt.Errorf("démarrage du secondaire : %w (journalctl -u argonis-secondary)", err)
	}
	sys.say("service argonis-secondary démarré")
	return nil
}

// register enregistre le secondaire auprès du principal ; en gardant la configuration, il
// vérifie seulement qu'il l'a déjà été.
func (s Sys) register(ctx context.Context, p Plan) error {
	conf := s.path("/etc/argonis/secondary.env")
	if p.Keep {
		if _, err := os.Stat(conf); err != nil {
			return errors.New("secondaire non enregistré : relancez l'assistant et collez le jeton du principal")
		}
		return nil
	}
	url := cmp.Or(p.JoinURL, TokenURL(p.JoinToken))
	if url == "" {
		return errors.New("ce jeton ne contient pas l'adresse du principal : précisez-la (--join https://principal:8485)")
	}
	if err := s.Join(ctx, url, p.JoinToken, p.NodeName, s.path("/var/lib/argonis/node.key"), conf); err != nil {
		return fmt.Errorf("enregistrement auprès du principal : %w", err)
	}
	s.say("machine %s enregistrée auprès de %s", p.NodeName, url)
	return nil
}

type envFile struct {
	name  string
	mode  os.FileMode
	group string
	set   map[string]string
}

// writeEnv écrit /etc/argonis/<name> à partir du modèle embarqué. Avec keep, un
// fichier existant est laissé tel quel ; sinon il est sauvegardé en .bak.
func (s Sys) writeEnv(f envFile, keep bool) error {
	dst := s.path("/etc/argonis/" + f.name)
	_, err := os.Stat(dst)
	exists := err == nil
	if exists && keep {
		return nil
	}
	tpl, err := fs.ReadFile(systemd.Files, f.name)
	if err != nil {
		return err
	}
	content := string(tpl)
	for k, v := range f.set {
		content = SetEnv(content, k, v)
	}
	if exists {
		old, err := os.ReadFile(dst)
		if err != nil {
			return err
		}
		if string(old) == content {
			return nil
		}
		if err := os.WriteFile(dst+".bak", old, 0o600); err != nil {
			return err
		}
		s.say("ancienne configuration sauvegardée dans /etc/argonis/%s.bak", f.name)
	}
	if err := writeFileMode(dst, []byte(content), f.mode); err != nil {
		return err
	}
	if s.Chown != nil {
		if err := s.Chown(dst, rootUser, f.group); err != nil {
			return err
		}
	}
	s.say("/etc/argonis/%s écrit", f.name)
	return nil
}

// keepDocker : en gardant la configuration, ne réécrit que la ligne ARGONIS_DOCKER des
// fichiers names (quand l'assistant l'a repassée en auto). Rien d'autre n'y change ; un
// fichier sans cette ligne est laissé tel quel.
func (s Sys) keepDocker(p Plan, names ...string) error {
	if !p.Keep || !p.DockerSet {
		return nil
	}
	for _, name := range names {
		dst := s.path("/etc/argonis/" + name)
		old, err := os.ReadFile(dst)
		if err != nil {
			continue
		}
		if _, set := ReadEnv(dst)[envDocker]; !set {
			continue
		}
		content := SetEnv(string(old), envDocker, p.Docker)
		if content == string(old) {
			continue
		}
		info, err := os.Stat(dst)
		if err != nil {
			return err
		}
		if err := writeFileMode(dst, []byte(content), info.Mode().Perm()); err != nil {
			return err
		}
		s.say("/etc/argonis/%s : %s=%s", name, envDocker, p.Docker)
	}
	return nil
}

// writeFileMode écrit un fichier sans jamais l'exposer avec des droits plus larges.
func writeFileMode(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	fh, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := fh.Write(b); err != nil {
		return errors.Join(err, fh.Close())
	}
	if err := fh.Chmod(mode); err != nil { // umask
		return errors.Join(err, fh.Close())
	}
	if err := fh.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// mkdir crée un dossier appartenant à root, du groupe donné.
func (s Sys) mkdir(p string, mode os.FileMode, group string) error {
	dst := s.path(p)
	if err := os.MkdirAll(dst, 0o755); err != nil { //nolint:gosec // G301 : les droits voulus sont posés par Chmod juste après
		return err
	}
	if s.Chown != nil { // avant chmod : chown peut retirer le bit setgid
		if err := s.Chown(dst, rootUser, group); err != nil {
			return err
		}
	}
	return os.Chmod(dst, mode)
}

func (s Sys) installUnits(ctx context.Context, units ...string) error {
	if err := os.MkdirAll(s.path("/etc/systemd/system"), 0o755); err != nil { //nolint:gosec // G301 : dossier système, 0755 comme le veut systemd
		return err
	}
	for _, u := range units {
		b, err := fs.ReadFile(systemd.Files, u)
		if err != nil {
			return err
		}
		if err := writeFileMode(s.path("/etc/systemd/system/"+u), b, 0o644); err != nil {
			return err
		}
	}
	return s.Run(ctx, "systemctl", "daemon-reload")
}

// disable arrête un service de l'autre rôle s'il était installé.
func (s Sys) disable(ctx context.Context, unit string) error {
	path := s.path("/etc/systemd/system/" + unit)
	if !exists(path) {
		return nil
	}
	_ = s.Run(ctx, "systemctl", "disable", "--now", "--quiet", unit)
	if err := os.Remove(path); err != nil {
		return err
	}
	s.say("%s retiré (changement de rôle)", unit)
	return nil
}

// SetEnv remplace la ligne KEY= (ou sa version commentée #KEY=) par KEY=value,
// ou l'ajoute à la fin. Une valeur vide laisse une ligne commentée intacte.
func SetEnv(content, key, value string) string {
	lines := strings.Split(content, "\n")
	for i, l := range lines {
		t := strings.TrimSpace(l)
		commented := strings.HasPrefix(t, "#")
		if strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(t, "#")), key+"=") {
			if commented && value == "" {
				return content
			}
			lines[i] = key + "=" + value
			return strings.Join(lines, "\n")
		}
	}
	if value == "" {
		return content
	}
	if !strings.HasSuffix(content, "\n") && content != "" {
		content += "\n"
	}
	return content + key + "=" + value + "\n"
}

// ReadEnv lit les valeurs d'un fichier KEY=valeur (lignes commentées ignorées).
func ReadEnv(path string) map[string]string {
	out := map[string]string{}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if k, v, ok := strings.Cut(l, "="); ok {
			out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return out
}

// rootUser : propriétaire des fichiers installés.
const rootUser = "root"
