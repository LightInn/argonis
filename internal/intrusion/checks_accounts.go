package intrusion

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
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

// loginSeverity : la gravité d'une session ou d'une clé sur ce compte. Sur root (UID 0), une
// clé ajoutée donne la machine entière sans rien d'autre à franchir : critique, comme un second
// compte root.
func (a account) loginSeverity() Severity {
	switch {
	case a.uid == 0:
		return SevCritical
	case expectedLogin[a.name]:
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

// noLoginShells : liste fermée, par chemin complet, des programmes qui n'ouvrent pas de
// session. Le nom seul ne suffit pas (/tmp/nologin serait le programme de n'importe qui), et un
// shell vide vaut /bin/sh : connexion possible.
var noLoginShells = map[string]bool{
	"/usr/sbin/nologin": true, "/sbin/nologin": true, "/usr/bin/nologin": true, "/bin/nologin": true,
	"/bin/false": true, "/usr/bin/false": true, "/bin/sync": true, "/usr/bin/sync": true,
	"/sbin/halt": true, "/usr/sbin/halt": true, "/sbin/shutdown": true, "/usr/sbin/shutdown": true,
}

func shellAllowsLogin(sh string) bool { return !noLoginShells[sh] }

// passwordLocked : le champ de shadow ne contient aucun hachage utilisable (« * », « ! »,
// « !! », ou un hachage désactivé par « ! » en tête). Tout autre contenu, hachage DES de 13
// caractères compris, est un mot de passe.
func passwordLocked(p string) bool { return p == "*" || strings.HasPrefix(p, "!") }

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
	var keys *sshdKeys // lus au premier compte de service à shell
	for _, a := range accs {
		if a.uid == 0 && a.name != rootUser {
			rule("uid0:"+a.name, SevCritical, "Compte "+a.name+" avec les droits de root (UID 0)", "Un compte autre que root a l'identifiant 0.")
		}
		p, known := pw[a.name]
		unreachable := false
		if a.isService() && shellAllowsLogin(a.shell) {
			if keys == nil {
				k := readSSHDKeys(ctx, e)
				keys = &k
			}
			// Un shell ne sert que si quelque chose ouvre le compte : la règle le dit.
			if by := reach(ctx, e, a, p, known, keys); len(by) > 0 {
				rule("shell:"+a.name, a.loginSeverity(), "Compte de service "+a.name+" avec un shell de connexion",
					"Shell : "+a.shell+" ; joignable par : "+strings.Join(by, ", "))
			} else {
				unreachable = true
			}
		}
		if p, ok := pw[a.name]; ok {
			if p == "" {
				rule("emptypw:"+a.name, SevCritical, "Compte "+a.name+" sans mot de passe", "Le champ mot de passe est vide : connexion possible sans secret.")
			} else if a.isService() && !passwordLocked(p) {
				rule("syspw:"+a.name, SevHigh, "Compte de service "+a.name+" avec un mot de passe défini", "Un compte système n'a normalement pas de mot de passe.")
			}
		}
		expected, reason := accountOrigin(a, p, known, unreachable)
		settles := ""
		if unreachable {
			settles = "shell:" + a.name
		}
		out = append(out, Observation{
			Check: checkAccounts, Key: "user:" + a.name, Kind: KindState, Severity: SevHigh,
			Title:       "Compte " + a.name,
			Detail:      fmt.Sprintf("uid %d, gid %d, dossier %s, shell %s", a.uid, a.gid, a.home, a.shell),
			Fingerprint: fmt.Sprintf("%d:%d:%s:%s", a.uid, a.gid, a.home, a.shell),
			Expected:    expected, Reason: reason, Inert: expected, // sans shell ni droit d'administration
			Settles: settles,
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
		sev := SevMedium
		if adminGroups[f[0]] {
			sev = SevHigh // ses membres peuvent devenir root
		}
		out = append(out, Observation{
			Check: checkAccounts, Key: "group:" + f[0], Kind: KindState, Severity: sev,
			Title: "Groupe " + f[0], Detail: "membres : " + strings.Join(members, ", "),
			Fingerprint: f[2] + ":" + strings.Join(members, ","),
			Expected:    expected, Reason: reason, Inert: expected, // sans shell ni droit d'administration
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
	case passwordLocked(p):
		return "mot de passe verrouillé"
	case strings.HasPrefix(p, "$"):
		return "mot de passe défini"
	}
	return "mot de passe défini (ancien format ou inconnu)"
}

// accountOrigin : un compte système (UID < 1000) sans shell de connexion ni mot de passe est
// attendu, comme un compte de service à shell que rien ne rend joignable (unreachable : mot de
// passe verrouillé, aucune clé) ; tout compte qui peut ouvrir une session mérite un regard, root
// compris.
func accountOrigin(a account, pw string, known, unreachable bool) (bool, string) {
	pass := passwordState(pw, known)
	locked := known && passwordLocked(pw)
	switch {
	case a.uid == 0 && a.name != rootUser:
		return false, "second compte avec les droits de root (UID 0)"
	case a.isService() && unreachable:
		return true, unreachableReason(a)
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
// Groupes nommés plusieurs fois ci-dessous.
const (
	groupSudo = "sudo"
	groupAdm  = "adm"
)

var adminGroups = map[string]bool{
	rootUser: true, groupSudo: true, "wheel": true, "admin": true, groupAdm: true, "shadow": true, "disk": true,
	"kmem": true, "staff": true, "docker": true, "lxd": true, "incus-admin": true, "libvirt": true, "systemd-journal": true,
}

// groupUse dit ce que donne d'ordinaire un groupe courant, pour juger d'un coup d'œil ses
// membres. Ce n'est qu'un indice : le groupe reste à regarder.
var groupUse = map[string]string{
	rootUser: "accès aux fichiers du groupe root", groupSudo: "toutes les commandes en root (sudo)", "wheel": "toutes les commandes en root (sudo)",
	"admin": "l'administration (sudo, sur les anciennes Ubuntu)", groupAdm: "la lecture des journaux système", "shadow": "la lecture des hachages des mots de passe",
	"disk": "accès aux disques bruts, donc root", "kmem": "accès à la mémoire du noyau", "staff": "l'écriture dans /usr/local, donc root",
	"docker": "la commande de Docker, donc root", "lxd": "la commande de LXD, donc root", "incus-admin": "la commande d'Incus, donc root",
	"libvirt": "la commande des machines virtuelles, donc root", "systemd-journal": "la lecture de tout le journal",
	"audio": "accès au son", "cdrom": "accès aux lecteurs optiques", "floppy": "accès aux lecteurs de disquettes", "dip": "les connexions par modem",
	"video": "accès à l'affichage et aux caméras", "plugdev": "accès aux périphériques amovibles", "users": "accès aux fichiers communs des utilisateurs",
	"netdev": "les réglages du réseau (Wi-Fi)", "dialout": "accès aux ports série", "lpadmin": "l'administration des imprimantes",
	"bluetooth": "accès au Bluetooth", "scanner": "accès aux scanners", "input": "accès aux claviers et souris", "render": "le calcul graphique",
	"kvm": "la virtualisation",
}

// installerGroups : groupes où l'installateur de Debian et cloud-init mettent le premier compte.
var installerGroups = map[string]bool{
	"audio": true, "cdrom": true, "floppy": true, "dip": true, "video": true, "plugdev": true, "users": true, "netdev": true,
	"dialout": true, "lpadmin": true, "bluetooth": true, "scanner": true, groupAdm: true, groupSudo: true,
}

// membersReason décrit les membres d'un groupe et ce qu'il leur donne. Pour les groupes où
// l'installation met d'ordinaire le premier compte (son, vidéo, périphériques amovibles…), la
// raison est la même pour tous, pour qu'ils se relisent d'un coup.
func membersReason(name string, members []string) string {
	r := strings.Join(members, ", ") + " en " + map[bool]string{true: "est membre", false: "sont membres"}[len(members) == 1]
	if installerGroups[name] && !adminGroups[name] {
		return r + ", comme l'installation y met d'ordinaire le premier compte (son, vidéo, périphériques…)"
	}
	if use, ok := groupUse[name]; ok {
		r += " : " + use
	}
	if installerGroups[name] {
		r += " (l'installation y met d'ordinaire le premier compte)"
	}
	return r
}

// others : les membres autres que le compte name.
func others(members []string, name string) []string {
	var out []string
	for _, m := range members {
		if m != name {
			out = append(out, m)
		}
	}
	return out
}

// groupOrigin : un groupe sans membre est attendu s'il est système (GID < 1000) ou le groupe
// personnel d'un compte (même nom, groupe principal de ce compte), lequel est relu de son côté,
// tant que personne d'autre n'y est.
// Un groupe avec membres reste à regarder : aucune liste ne dit quels groupes donnent des droits
// (un groupe nommé dans /etc/sudoers.d, celui d'un outil…).
func groupOrigin(name, gidField string, members []string, primary map[string]int) (bool, string) {
	gid, err := strconv.Atoi(gidField)
	if err != nil {
		return false, "identifiant de groupe illisible"
	}
	personal := false
	if g, ok := primary[name]; ok && g == gid {
		personal = true
	}
	switch {
	case len(members) > 0 && adminGroups[name]:
		return false, "droits d'administration, " + membersReason(name, members)
	case len(members) > 0 && installerGroups[name]:
		// Son, vidéo, lecteurs, périphériques amovibles : aucun droit d'administration.
		return true, membersReason(name, members) + ", sans droit d'administration"
	case len(members) > 0 && !personal:
		return false, membersReason(name, members)
	case personal && len(others(members, name)) > 0:
		return false, "groupe personnel de " + name + ", partagé avec " + strings.Join(others(members, name), ", ") + " : ils accèdent à ses fichiers"
	case personal:
		return true, "groupe personnel du compte " + name
	case gid < 1000 || gid == 65534:
		return true, fmt.Sprintf("groupe système (GID %d), sans membre", gid)
	}
	return false, fmt.Sprintf(reasonEmptyGroup+" (GID %d) sans membre, qui n'est le groupe personnel d'aucun compte", gid)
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

// optionNames : les noms des options d'une clé autorisée (« command, from, restrict »), sans leurs
// valeurs, qui peuvent porter un secret (environment=).
func optionNames(opts string) string {
	var names []string
	quoted, start := false, 0
	for i := 0; i <= len(opts); i++ {
		if i < len(opts) && opts[i] == '"' && (i == 0 || opts[i-1] != '\\') {
			quoted = !quoted
		}
		if i == len(opts) || opts[i] == ',' && !quoted {
			if n, _, _ := strings.Cut(strings.TrimSpace(opts[start:i]), "="); n != "" {
				names = append(names, n)
			}
			start = i + 1
		}
	}
	return strings.Join(names, ", ")
}

func isKeyType(t string) bool {
	return strings.HasPrefix(t, "ssh-") || strings.HasPrefix(t, "ecdsa-sha2-") || strings.HasPrefix(t, "sk-ssh-") || strings.HasPrefix(t, "sk-ecdsa-")
}

// CheckSSHKeys suit les clés publiques autorisées, par empreinte. Sur un compte de service, la
// présence d'une clé est anormale en soi.
var CheckSSHKeys = Check{ID: checkSSHKeys, Removal: true, Run: func(ctx context.Context, e *Env) ([]Observation, error) {
	accs, err := readAccounts(ctx, e)
	if err != nil {
		return nil, err
	}
	var out []Observation
	seenFile := map[string]bool{}
	seenKey := map[string]bool{}
	var known *keySources // lues au premier besoin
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
			if unreadableEntry(err) {
				out = append(out, unreadableObs(checkSSHKeys, path, err))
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
				if known == nil {
					known = loadKeySources(ctx, e)
				}
				expected, reason := known.origin(a.name, strings.Join(tok[:i], " "), tok[i+1])
				o := Observation{
					Check: checkSSHKeys, Key: key, Severity: a.loginSeverity(), Title: "Clé SSH autorisée pour " + a.name + " (" + fp + ")",
					Detail: detail, Path: path, Reason: reason, Expected: expected,
				}
				if a.isService() {
					// Acceptée, la règle se rouvre si une option change (command=, from=, restrict
					// retirés) : l'empreinte les couvre, le commentaire non.
					o.Kind, o.Fingerprint = KindRule, fp+" "+sha([]byte(strings.Join(tok[:i], " ")))
					if names := optionNames(strings.Join(tok[:i], " ")); names != "" {
						o.Detail += ", options : " + trunc(names, 120)
					}
				} else {
					o.Kind, o.Fingerprint = KindState, fp
				}
				out = append(out, o)
			}
		}
	}
	return out, nil
}}

// keySources : les clés dont on connaît la provenance. cloud-init garde celles que l'hébergeur
// a reçues à la création du serveur (/run/cloud-init/instance-data.json, v1.public_ssh_keys) ;
// Coolify garde la sienne, qui lui sert à piloter le serveur, dans /data/coolify/ssh/keys.
type keySources struct {
	cloud, coolify map[string]bool // clé (base64) → connue
}

const (
	cloudInstanceData = "/run/cloud-init/instance-data.json"
	coolifyKeys       = "/data/coolify/ssh/keys"
)

func loadKeySources(ctx context.Context, e *Env) *keySources {
	return &keySources{cloud: cloudKeys(ctx, e), coolify: coolifyKeySet(ctx, e)}
}

// keyBlob : la clé (base64) d'une ligne « type clé commentaire ».
func keyBlob(line string) string {
	if f := strings.Fields(line); len(f) >= 2 {
		return f[1]
	}
	return ""
}

func cloudKeys(ctx context.Context, e *Env) map[string]bool {
	out := map[string]bool{}
	b, err := e.Read(ctx, cloudInstanceData)
	if err != nil {
		return out
	}
	var d struct {
		V1 struct {
			Keys []string `json:"public_ssh_keys"`
		} `json:"v1"`
	}
	if json.Unmarshal(b, &d) != nil {
		return out
	}
	for _, l := range d.V1.Keys {
		out[keyBlob(l)] = true
	}
	delete(out, "")
	return out
}

func coolifyKeySet(ctx context.Context, e *Env) map[string]bool {
	out := map[string]bool{}
	names, _ := e.List(ctx, coolifyKeys)
	for _, n := range names {
		if !strings.HasSuffix(n, ".pub") {
			continue
		}
		if b, err := e.Read(ctx, coolifyKeys+"/"+n); err == nil {
			out[keyBlob(string(b))] = true
		}
	}
	delete(out, "")
	return out
}

// cloudInitNoRoot : la ligne que cloud-init met devant la clé de root quand l'image a un compte
// par défaut : elle refuse la session et renvoie vers ce compte.
var cloudInitNoRoot = regexp.MustCompile(`^no-port-forwarding,no-agent-forwarding,no-X11-forwarding,command="echo 'Please login as the user \\"([a-z_][a-z0-9_-]*)\\" rather than the user \\"root\\".';echo;sleep 10;exit 142"$`)

// origin dit d'où vient la clé blob du compte user (options : ce qui la précède sur sa ligne).
func (k *keySources) origin(user, options, blob string) (bool, string) {
	if m := cloudInitNoRoot.FindStringSubmatch(options); m != nil && user == rootUser {
		return true, "posée par cloud-init pour refuser root : elle n'ouvre aucune session et renvoie vers le compte " + m[1]
	}
	switch {
	case options != "":
	case k.cloud[blob]:
		return true, "clé donnée à l'hébergeur à la création du serveur (cloud-init) : elle ouvre une session de " + user
	case k.coolify[blob] && user == rootUser:
		return true, "clé de Coolify, qui pilote ce serveur par SSH (" + coolifyKeys + ")"
	}
	return false, "ouvre une session de " + user + " : vérifiez que c'est la vôtre"
}
