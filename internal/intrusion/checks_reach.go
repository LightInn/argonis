package intrusion

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Un compte de service à shell (postgres de Debian) n'ouvre une session que si quelque chose le
// rend joignable : un mot de passe utilisable, ou une clé SSH. Verrouillé et sans clé, personne
// ne s'y connecte ; seuls root (su) et son service s'en servent. La règle « shell de connexion »
// ne vaut alors rien : l'élément est attendu, et la règle naît dès que l'un des deux change.

// sshdKeys : ce que la configuration du serveur SSH dit des clés autorisées, pour tous les comptes.
// Toutes les valeurs d'AuthorizedKeysFile sont gardées, Match compris : un fichier de plus ne
// fait que rendre un compte joignable plus tôt.
type sshdKeys struct {
	files   []string // motifs d'AuthorizedKeysFile (%h, %u, %U, %%), en plus des deux par défaut
	command string   // AuthorizedKeysCommand, s'il est réglé : des clés qu'on ne lit pas
}

// sshdConfig : la configuration du serveur SSH, et son dossier de compléments.
const sshdConfig = "/etc/ssh/sshd_config"

func readSSHDKeys(ctx context.Context, e *Env) sshdKeys {
	var k sshdKeys
	confs := []string{sshdConfig}
	if names, err := e.List(ctx, sshdConfig+".d"); err == nil {
		for _, n := range names {
			if strings.HasSuffix(n, ".conf") {
				confs = append(confs, sshdConfig+".d/"+n)
			}
		}
	}
	for _, c := range confs {
		if b, err := e.Read(ctx, c); err == nil {
			for _, l := range strings.Split(string(b), "\n") {
				k.line(strings.Fields(l))
			}
		}
	}
	return k
}

// line : une ligne de la configuration, déjà découpée.
func (k *sshdKeys) line(f []string) {
	if len(f) < 2 || strings.HasPrefix(f[0], "#") {
		return
	}
	switch strings.ToLower(f[0]) {
	case "authorizedkeysfile":
		for _, p := range f[1:] {
			if !strings.EqualFold(p, "none") && !slices.Contains(k.files, p) {
				k.files = append(k.files, p)
			}
		}
	case "authorizedkeyscommand":
		if !strings.EqualFold(f[1], "none") && k.command == "" {
			k.command = trunc(strings.Join(f[1:], " "), 80)
		}
	}
}

// keyFiles : les fichiers de clés d'un compte, par défaut puis ceux de la configuration.
func (k *sshdKeys) keyFiles(a account) []string {
	home := strings.TrimRight(a.home, "/")
	out := []string{home + "/.ssh/authorized_keys", home + "/.ssh/authorized_keys2"}
	for _, p := range k.files {
		p = strings.NewReplacer("%%", "%", "%h", home, "%u", a.name, "%U", strconv.Itoa(a.uid)).Replace(p)
		if strings.HasPrefix(p, "~/") {
			p = home + p[1:]
		}
		if !strings.HasPrefix(p, "/") {
			p = home + "/" + p
		}
		if p = path.Clean(p); !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// reach : par où un compte s'ouvre de l'extérieur ; vide : par rien (mot de passe verrouillé,
// aucune clé). Un fichier de clés qui ne se lit pas compte comme une porte : on ne sait pas.
func reach(ctx context.Context, e *Env, a account, pw string, known bool, k *sshdKeys) []string {
	var by []string
	if !known || !passwordLocked(pw) {
		by = append(by, passwordState(pw, known))
	}
	if a.home != "" && a.home != "/nonexistent" && a.home != "/dev/null" {
		for _, f := range k.keyFiles(a) {
			b, err := e.Read(ctx, f)
			switch {
			case skippable(err):
			case err != nil:
				by = append(by, "fichier de clés illisible ("+f+")")
			default:
				if n := countKeys(b); n > 0 {
					by = append(by, fmt.Sprintf("%d clé%s SSH dans %s", n, plural(n), f))
				}
			}
		}
	}
	if k.command != "" {
		by = append(by, "AuthorizedKeysCommand ("+k.command+") peut lui donner des clés")
	}
	return by
}

func countKeys(b []byte) int {
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if slices.ContainsFunc(splitFields(l), isKeyType) {
			n++
		}
	}
	return n
}

func plural(n int) string {
	if n > 1 {
		return "s"
	}
	return ""
}

// shellServices : comptes que des paquets courants créent avec un shell, pour le dire. Le nom ne
// décide de rien : verrouillé et sans clé, n'importe quel compte de service à shell est attendu.
var shellServices = map[string]string{
	"postgres": "postgresql", // postgresql-common : adduser --system --shell /bin/bash
	"jenkins":  "jenkins",    // dépôt de Jenkins : --shell /bin/bash
	"git":      "gitlab-ce",  // GitLab Omnibus : /bin/sh
}

// unreachableReason : pourquoi un compte de service à shell est attendu.
func unreachableReason(a account) string {
	who := fmt.Sprintf("compte système (UID %d) avec le shell %s", a.uid, a.shell)
	if p, ok := shellServices[a.name]; ok {
		who = "compte du paquet " + p + " (shell " + a.shell + ")"
	}
	return who + " : mot de passe verrouillé, aucune clé SSH"
}
