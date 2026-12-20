package intrusion

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

type account struct {
	name, home, shell string
	uid, gid          int
}

// isService : compte système, qui ne devrait ni avoir de mot de passe ni ouvrir de session.
func (a account) isService() bool {
	return a.name != rootUser && (a.uid < 1000 || a.uid == 65534)
}

// expectedLogin : comptes système qui ouvrent une session ou reçoivent des clés par conception
// (PostgreSQL de Debian, git de Gitea et GitLab). Ils restent signalés, en gravité moyenne.
var expectedLogin = map[string]bool{"postgres": true, "git": true, "gitea": true, "gitlab": true, "gitlab-runner": true, "backup": true}

func (a account) loginSeverity() Severity {
	if expectedLogin[a.name] {
		return SevMedium
	}
	return SevHigh
}

func readAccounts(ctx context.Context, e *Env) ([]account, error) {
	b, err := e.Read(ctx, "/etc/passwd")
	if errors.Is(err, ErrNotExist) {
		return nil, fmt.Errorf("/etc/passwd absent : %w", ErrUnreadable)
	}
	if err != nil {
		return nil, fmt.Errorf("/etc/passwd : %w", err)
	}
	var out []account
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(strings.TrimSpace(l), ":")
		if len(f) < 7 || f[0] == "" || strings.HasPrefix(f[0], "#") {
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, account{name: f[0], uid: uid, gid: gid, home: f[5], shell: f[6]})
	}
	return out, nil
}

var noLoginShells = map[string]bool{"nologin": true, "false": true, "sync": true, "halt": true, "shutdown": true}

func shellAllowsLogin(sh string) bool {
	if sh == "" {
		return false
	}
	return !noLoginShells[sh[strings.LastIndex(sh, "/")+1:]]
}

// CheckAccounts : comptes anormaux (règles) et liste des comptes et groupes (état).
// Le champ « mot de passe » de shadow n'est lu que pour savoir s'il est vide ou défini : il
// n'est ni gardé, ni recopié.
var CheckAccounts = Check{ID: checkAccounts, Removal: true, Run: func(ctx context.Context, e *Env) ([]Observation, error) {
	accs, err := readAccounts(ctx, e)
	if err != nil {
		return nil, err
	}
	sb, err := e.Read(ctx, "/etc/shadow")
	if err != nil {
		return nil, fmt.Errorf("/etc/shadow : %w", err)
	}
	gb, err := e.Read(ctx, "/etc/group")
	if err != nil {
		return nil, fmt.Errorf("/etc/group : %w", err)
	}
	pw := map[string]string{}
	for _, l := range strings.Split(string(sb), "\n") {
		if f := strings.SplitN(l, ":", 3); len(f) >= 2 {
			pw[f[0]] = f[1]
		}
	}
	var out []Observation
	rule := func(key string, sev Severity, title, detail string) {
		out = append(out, Observation{Check: checkAccounts, Key: key, Kind: KindRule, Severity: sev, Title: title, Detail: detail})
	}
	for _, a := range accs {
		if a.uid == 0 && a.name != rootUser {
			rule("uid0:"+a.name, SevCritical, "Compte "+a.name+" avec les droits de root (UID 0)", "Un compte autre que root a l'identifiant 0.")
		}
		if a.isService() && shellAllowsLogin(a.shell) {
			rule("shell:"+a.name, a.loginSeverity(), "Compte de service "+a.name+" avec un shell de connexion", "Shell : "+a.shell)
		}
		if p, ok := pw[a.name]; ok {
			if p == "" {
				rule("emptypw:"+a.name, SevCritical, "Compte "+a.name+" sans mot de passe", "Le champ mot de passe est vide : connexion possible sans secret.")
			} else if a.isService() && strings.HasPrefix(p, "$") {
				rule("syspw:"+a.name, SevHigh, "Compte de service "+a.name+" avec un mot de passe défini", "Un compte système n'a normalement pas de mot de passe.")
			}
		}
		p, known := pw[a.name]
		expected, reason := accountOrigin(a, p, known)
		out = append(out, Observation{
			Check: checkAccounts, Key: "user:" + a.name, Kind: KindState, Severity: SevHigh,
			Title:       "Compte " + a.name,
			Detail:      fmt.Sprintf("uid %d, gid %d, dossier %s, shell %s", a.uid, a.gid, a.home, a.shell),
			Fingerprint: fmt.Sprintf("%d:%d:%s:%s", a.uid, a.gid, a.home, a.shell),
			Expected:    expected, Reason: reason,
		})
	}
	primary := map[string]int{} // compte → son groupe principal
	for _, a := range accs {
		primary[a.name] = a.gid
	}
	for _, l := range strings.Split(string(gb), "\n") {
		f := strings.Split(strings.TrimSpace(l), ":")
		if len(f) < 4 || f[0] == "" || strings.HasPrefix(f[0], "#") {
			continue
		}
		var members []string
		for _, m := range strings.Split(f[3], ",") {
			if m != "" {
				members = append(members, m)
			}
		}
		sort.Strings(members)
		expected, reason := groupOrigin(f[0], f[2], members, primary)
		out = append(out, Observation{
			Check: checkAccounts, Key: "group:" + f[0], Kind: KindState, Severity: SevMedium,
			Title: "Groupe " + f[0], Detail: "membres : " + strings.Join(members, ", "),
			Fingerprint: f[2] + ":" + strings.Join(members, ","),
			Expected:    expected, Reason: reason,
		})
	}
	return out, nil
}}

// passwordState décrit le champ mot de passe de shadow sans jamais le recopier.
func passwordState(p string, known bool) string {
	switch {
	case !known:
		return "mot de passe inconnu (absent de /etc/shadow)"
	case p == "":
		return "sans mot de passe"
	case strings.HasPrefix(p, "$"):
		return "mot de passe défini"
	}
	return "mot de passe verrouillé"
}

// accountOrigin : un compte système (UID < 1000) sans shell de connexion ni mot de passe est
// attendu ; tout compte qui peut ouvrir une session mérite un regard, root compris.
func accountOrigin(a account, pw string, known bool) (bool, string) {
	pass := passwordState(pw, known)
	locked := known && pw != "" && !strings.HasPrefix(pw, "$")
	switch {
	case a.isService() && !shellAllowsLogin(a.shell) && locked:
		return true, fmt.Sprintf("compte système (UID %d), sans shell de connexion ni mot de passe", a.uid)
	case a.name == rootUser:
		return false, "root : shell " + a.shell + ", " + pass
	case shellAllowsLogin(a.shell):
		if a.isService() {
			return false, "compte système avec un shell de connexion (" + a.shell + "), " + pass
		}
		return false, "compte de connexion : shell " + a.shell + ", " + pass
	case a.isService():
		return false, fmt.Sprintf("compte système (UID %d) sans shell, mais %s", a.uid, pass)
	}
	return false, fmt.Sprintf("compte d'utilisateur (UID %d) sans shell de connexion, %s", a.uid, pass)
}

// adminGroups donnent, à leurs membres, root ou de quoi le devenir (sudo, docker, disque brut,
// hachages des mots de passe, journaux…).
var adminGroups = map[string]bool{
	rootUser: true, "sudo": true, "wheel": true, "admin": true, "adm": true, "shadow": true, "disk": true,
	"kmem": true, "staff": true, "docker": true, "lxd": true, "incus-admin": true, "libvirt": true, "systemd-journal": true,
}

// groupOrigin : un groupe système (GID < 1000) est attendu, sauf s'il donne des droits
// d'administration à quelqu'un ; un groupe d'utilisateur l'est s'il est le groupe personnel d'un
// compte (même nom, groupe principal de ce compte), lequel est relu de son côté.
func groupOrigin(name, gidField string, members []string, primary map[string]int) (bool, string) {
	gid, err := strconv.Atoi(gidField)
	if err != nil {
		return false, "identifiant de groupe illisible"
	}
	if adminGroups[name] && len(members) > 0 {
		return false, "donne des droits d'administration à " + strings.Join(members, ", ")
	}
	if gid < 1000 || gid == 65534 {
		if len(members) == 0 {
			return true, fmt.Sprintf("groupe système (GID %d), sans membre", gid)
		}
		return true, fmt.Sprintf("groupe système (GID %d), sans droit d'administration", gid)
	}
	if g, ok := primary[name]; ok && g == gid {
		return true, "groupe personnel du compte " + name
	}
	return false, fmt.Sprintf("groupe d'utilisateurs (GID %d) : %s", gid, cmp.Or(strings.Join(members, ", "), "aucun membre"))
}

func splitFields(s string) []string {
	var out []string
	var cur strings.Builder
	q := false
	for _, r := range s {
		switch {
		case r == '"':
			q = !q
			cur.WriteRune(r)
		case (r == ' ' || r == '\t') && !q:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func isKeyType(t string) bool {
	return strings.HasPrefix(t, "ssh-") || strings.HasPrefix(t, "ecdsa-sha2-") || strings.HasPrefix(t, "sk-ssh-") || strings.HasPrefix(t, "sk-ecdsa-")
}

// CheckSSHKeys suit les clés publiques autorisées, par empreinte. Sur un compte de service, la
// présence d'une clé est anormale en soi.
var CheckSSHKeys = Check{ID: "cles-ssh", Removal: true, Run: func(ctx context.Context, e *Env) ([]Observation, error) {
	accs, err := readAccounts(ctx, e)
	if err != nil {
		return nil, err
	}
	var out []Observation
	seenFile := map[string]bool{}
	seenKey := map[string]bool{}
	for _, a := range accs {
		if a.home == "" || a.home == "/nonexistent" || a.home == "/dev/null" {
			continue
		}
		for _, name := range []string{"authorized_keys", "authorized_keys2"} {
			path := strings.TrimRight(a.home, "/") + "/.ssh/" + name
			if seenFile[path] {
				continue
			}
			seenFile[path] = true
			b, err := e.Read(ctx, path)
			if skippable(err) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("%s : %w", path, err)
			}
			for _, l := range strings.Split(string(b), "\n") {
				l = strings.TrimSpace(l)
				if l == "" || strings.HasPrefix(l, "#") {
					continue
				}
				tok := splitFields(l)
				i := 0
				for i < len(tok) && !isKeyType(tok[i]) {
					i++
				}
				if i+1 >= len(tok) {
					continue
				}
				blob, err := base64.StdEncoding.DecodeString(tok[i+1])
				if err != nil {
					continue
				}
				sum := sha256.Sum256(blob)
				fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
				key := "key:" + a.name + ":" + fp
				if seenKey[key] {
					continue
				}
				seenKey[key] = true
				detail := "compte " + a.name + ", " + tok[i]
				if strings.Contains(strings.Join(tok[:i], " "), "command=") {
					detail += ", commande forcée"
				}
				if c := strings.Join(tok[i+2:], " "); c != "" {
					detail += ", " + trunc(c, 60)
				}
				o := Observation{
					Check: "cles-ssh", Key: key, Severity: a.loginSeverity(), Title: "Clé SSH autorisée pour " + a.name + " (" + fp + ")",
					Detail: detail, Path: path, Reason: "ouvre une session de " + a.name + " : vérifiez que c'est la vôtre",
				}
				if a.isService() {
					o.Kind = KindRule
				} else {
					o.Kind, o.Fingerprint = KindState, fp
				}
				out = append(out, o)
			}
		}
	}
	return out, nil
}}
