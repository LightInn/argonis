package intrusion

import (
	"context"
	"fmt"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Un compte de service à shell (postgres de Debian) n'ouvre une session que si quelque chose le
// rend joignable : un mot de passe utilisable, ou une clé SSH. Verrouillé et sans clé, personne
// ne s'y connecte ; seuls root (su) et son service s'en servent. La règle « shell de connexion »
// ne vaut alors rien : l'élément est attendu, et la règle naît dès que l'un des deux change.

// sshdKeys : ce que la configuration du serveur SSH dit des portes d'un compte, pour tous les
// comptes. Toutes les valeurs sont gardées, Match compris : une porte de plus ne fait que rendre
// un compte joignable plus tôt.
type sshdKeys struct {
	files []string // motifs d'AuthorizedKeysFile (%h, %u, %U, %%), en plus des deux par défaut
	// doors : des portes ouvertes à tout compte qu'on ne lit pas compte par compte
	// (AuthorizedKeysCommand, TrustedUserCAKeys, HostbasedAuthentication).
	doors []string
}

// sshdConfig : la configuration du serveur SSH, et son dossier de compléments.
const sshdConfig = "/etc/ssh/sshd_config"

// sshdIncludeDepth : imbrication des Include suivie au plus (sshd en refuse au-delà de 16).
const sshdIncludeDepth = 16

func readSSHDKeys(ctx context.Context, e *Env) sshdKeys {
	var k sshdKeys
	seen := map[string]bool{}
	k.read(ctx, e, sshdConfig, seen, 0)
	// Lu même sans Include : une configuration qui l'aurait retiré n'en cache pas les fichiers.
	for _, c := range sshdInclude(ctx, e, sshdConfig+".d/*.conf") {
		k.read(ctx, e, c, seen, 0)
	}
	return k
}

// read : un fichier de configuration, et ceux qu'il inclut (Include).
func (k *sshdKeys) read(ctx context.Context, e *Env, file string, seen map[string]bool, depth int) {
	if seen[file] || depth > sshdIncludeDepth {
		return
	}
	seen[file] = true
	b, err := e.Read(ctx, file)
	if err != nil {
		return
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || !strings.EqualFold(f[0], "include") {
			k.line(f)
			continue
		}
		for _, p := range f[1:] {
			for _, c := range sshdInclude(ctx, e, p) {
				k.read(ctx, e, c, seen, depth+1)
			}
		}
	}
}

// sshdInclude : les fichiers que nomme un motif d'Include, relatif à /etc/ssh s'il n'est pas
// absolu, dans l'ordre des noms. Le motif ne porte que sur le nom du fichier.
func sshdInclude(ctx context.Context, e *Env, pat string) []string {
	if !strings.HasPrefix(pat, "/") {
		pat = "/etc/ssh/" + pat
	}
	dir, base := path.Split(path.Clean(pat))
	if !strings.ContainsAny(base, "*?[") {
		return []string{dir + base}
	}
	names, err := e.List(ctx, path.Clean(dir))
	if err != nil {
		return nil
	}
	sort.Strings(names)
	var out []string
	for _, n := range names {
		if ok, _ := path.Match(base, n); ok {
			out = append(out, dir+n)
		}
	}
	return out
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
		if !strings.EqualFold(f[1], "none") {
			k.door("AuthorizedKeysCommand (" + trunc(strings.Join(f[1:], " "), 80) + ") peut lui donner des clés")
		}
	case "trustedusercakeys":
		if !strings.EqualFold(f[1], "none") {
			k.door("TrustedUserCAKeys (" + trunc(f[1], 80) + ") : un certificat à son nom l'ouvre")
		}
	case "hostbasedauthentication":
		if strings.EqualFold(f[1], "yes") {
			k.door("HostbasedAuthentication yes : un hôte de confiance peut l'ouvrir")
		}
	}
}

func (k *sshdKeys) door(d string) {
	if !slices.Contains(k.doors, d) {
		k.doors = append(k.doors, d)
	}
}

// keyFiles : les fichiers de clés d'un compte, par défaut puis ceux de la configuration. Sans
// dossier utilisable (vide, /nonexistent, /dev/null), seuls les chemins absolus qui n'en
// dépendent pas restent : sshd les lit quand même, et la connexion passe.
func (k *sshdKeys) keyFiles(a account) []string {
	home := strings.TrimRight(a.home, "/")
	homeless := home == "" || home == "/nonexistent" || home == "/dev/null"
	var out []string
	if !homeless {
		out = append(out, home+"/.ssh/authorized_keys", home+"/.ssh/authorized_keys2")
	}
	for _, p := range k.files {
		relative := strings.Contains(p, "%h") || strings.HasPrefix(p, "~") || !strings.HasPrefix(p, "/")
		if homeless && relative {
			continue
		}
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
	return append(by, k.doors...)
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
