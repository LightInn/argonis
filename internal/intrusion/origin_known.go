package intrusion

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/LightInn/argonis/deploy/systemd"
)

// Fichiers qu'aucun paquet ne livre tels quels, mais dont on prouve la provenance par leur
// contenu : chaque règle n'accepte qu'une forme exacte, et tout écart (une ligne en plus, une
// option qui ouvre au lieu de fermer) laisse le fichier « à regarder ».

// knownWriter dit si le fichier path est l'œuvre reconnaissable d'un outil de la machine.
func (e *Env) knownWriter(ctx context.Context, ix *pkgIndex, path string, data []byte) (ok bool, why, pkg string) {
	switch {
	case strings.HasPrefix(path, "/etc/pam.d/common-"):
		// Chaque règle vient d'un profil vérifié contre la somme de son paquet : c'est une
		// preuve de paquet (pam-auth-update est livré par libpam-runtime), pas une ressemblance.
		if ok, why := e.pamGenerated(ctx, ix, path, data); ok {
			return true, why, "libpam-runtime"
		}
		return false, "", ""
	case strings.HasPrefix(path, "/etc/ssh/sshd_config.d/"):
		ok, why = sshdOnlyCloses(path, data)
	case path == "/etc/sudoers.d/90-cloud-init-users":
		ok, why = cloudInitSudoers(data, e.cloudDefaultUser(ctx))
	case k3sUnits[path]:
		ok, why = k3sUnit(data)
	case k3sEnvFiles[path]:
		ok, why = k3sEnv(data)
	case strings.HasPrefix(path, "/etc/systemd/system/argonis-"):
		ok, why = argonisUnit(path, data)
	}
	return ok, why, ""
}

// PAM : pam-auth-update écrit /etc/pam.d/common-* à partir des profils que livrent les paquets
// (/usr/share/pam-configs, vérifiés par leurs md5sums). Le fichier est reconnu si chacune de ses
// règles vient d'un de ces profils, dans l'ordre qu'écrit l'outil : bloc « Primary » (les sauts
// success=end deviennent le nombre de règles à sauter), repli pam_deny, pam_permit, puis bloc
// « Additional ». Une règle ajoutée à la main (auth sufficient pam_permit.so…) ou un saut
// modifié pour passer pam_deny laisse le fichier à regarder.

// pamRule : une règle de PAM, sans son type (auth, account…), espaces normalisés.
type pamRule struct{ control, module string }

// parsePamRule lit « contrôle module arguments » ; le contrôle peut être entre crochets.
func parsePamRule(s string) (pamRule, bool) {
	s = strings.ReplaceAll(strings.TrimSpace(s), "\t", " ")
	end := strings.Index(s, " ")
	if strings.HasPrefix(s, "[") {
		end = strings.Index(s, "]") + 1
	}
	if end <= 0 {
		return pamRule{}, false
	}
	r := pamRule{control: strings.Join(strings.Fields(s[:end]), " "), module: strings.Join(strings.Fields(s[end:]), " ")}
	return r, r.module != ""
}

// pamSections : sections des profils, dont le nom en minuscules est le type des règles.
var pamSections = []string{"Auth", "Account", "Password", "Session"}

// pamProfiles : règles des profils vérifiés, par section (Auth, Account…) et par bloc.
type pamProfiles struct {
	primary, additional map[string][]pamRule
	pkgs                []string
}

const pamConfigs = "/usr/share/pam-configs"

func (e *Env) loadPamProfiles(ctx context.Context, ix *pkgIndex) *pamProfiles {
	if ix.pam != nil {
		return ix.pam
	}
	p := &pamProfiles{primary: map[string][]pamRule{}, additional: map[string][]pamRule{}}
	ix.pam = p
	names, _ := e.List(ctx, pamConfigs)
	for _, n := range names {
		path := pamConfigs + "/" + n
		f, ok := ix.shipped[path]
		if !ok {
			continue // profil qu'aucun paquet ne livre : ses règles ne prouvent rien
		}
		b, err := e.Read(ctx, path)
		if m, _ := sums(b); err != nil || m != f.sum {
			continue
		}
		p.add(string(b))
		if !slices.Contains(p.pkgs, f.pkg) {
			p.pkgs = append(p.pkgs, f.pkg)
		}
	}
	return p
}

// add lit un profil : « Auth-Type: Primary », puis « Auth: » ou « Auth-Initial: » suivis de
// règles en retrait.
func (p *pamProfiles) add(profile string) {
	kind := map[string]string{}
	rules := map[string][]pamRule{}
	section := ""
	for _, l := range strings.Split(profile, "\n") {
		k, v, _ := strings.Cut(l, ":")
		switch {
		case l == "":
		case l[0] == ' ' || l[0] == '\t':
			if r, ok := parsePamRule(l); ok && section != "" {
				rules[section] = append(rules[section], r)
			}
		case strings.HasSuffix(k, "-Type"):
			kind[strings.TrimSuffix(k, "-Type")], section = strings.TrimSpace(v), ""
		case strings.TrimSpace(v) == "":
			section = strings.TrimSuffix(strings.TrimSuffix(k, "-Initial"), "-Final")
		default:
			section = ""
		}
	}
	for sec, rs := range rules {
		switch kind[sec] {
		case "Primary":
			p.primary[sec] = append(p.primary[sec], rs...)
		case "Additional":
			p.additional[sec] = append(p.additional[sec], rs...)
		}
	}
}

// pamFile lit /etc/pam.d/common-<suffix> : la section de ses règles et les règles, ou faux si
// une ligne n'est pas du type attendu.
func pamFile(suffix string, data []byte) (string, []pamRule, bool) {
	typ := strings.TrimSuffix(suffix, "-noninteractive")
	i := slices.IndexFunc(pamSections, func(s string) bool { return strings.EqualFold(s, typ) })
	if i < 0 || (suffix != typ && !strings.EqualFold(typ, pamSections[3])) {
		return "", nil, false
	}
	var rules []pamRule
	for _, l := range strings.Split(string(data), "\n") {
		l = strings.TrimSpace(strings.ReplaceAll(l, "\t", " "))
		if l == "" || l[0] == '#' {
			continue
		}
		t, rest, _ := strings.Cut(l, " ")
		r, ok := parsePamRule(rest)
		if t != typ || !ok {
			return "", nil, false
		}
		rules = append(rules, r)
	}
	return pamSections[i], rules, true
}

func (e *Env) pamGenerated(ctx context.Context, ix *pkgIndex, path string, data []byte) (bool, string) {
	sec, rules, ok := pamFile(strings.TrimPrefix(path, "/etc/pam.d/common-"), data)
	if !ok || ix.kind != pkgDpkg {
		return false, ""
	}
	mid := e.pamTemplate(ctx, ix, path)
	at := -1
	for i := 0; i+len(mid) <= len(rules); i++ {
		if slices.Equal(rules[i:i+len(mid)], mid) {
			at = i
			break
		}
	}
	if at < 0 {
		return false, ""
	}
	primary, additional := rules[:at], rules[at+len(mid):]
	if len(primary) == 1 && primary[0] == (pamRule{"[default=1]", "pam_permit.so"}) {
		primary = nil // aucun module principal : pam-auth-update saute le repli
	}
	prof := e.loadPamProfiles(ctx, ix)
	if !prof.matches(sec, primary, additional) {
		return false, ""
	}
	return true, "écrit par pam-auth-update à partir des profils des paquets (" + strings.Join(prof.pkgs, ", ") + "), sans règle ajoutée"
}

// pamFallback : les règles fixes que pam-auth-update écrit entre le bloc « Primary » et le bloc
// « Additional », quand son gabarit n'est pas lisible : le repli pam_deny, puis pam_permit.
var pamFallback = []pamRule{{"requisite", "pam_deny.so"}, {"required", "pam_permit.so"}}

// pamTemplates : les gabarits de pam-auth-update (libpam-runtime), un par fichier de /etc/pam.d.
const pamTemplates = "/usr/share/pam/"

// pamTemplate rend les règles fixes du gabarit de ce fichier, entre $<type>_primary et
// $<type>_additional : sur Debian 13, pam_umask y suit pam_permit. Le gabarit ne compte que
// s'il est tel que son paquet le livre ; sinon, pamFallback (celui de Debian 12 et d'Ubuntu).
func (e *Env) pamTemplate(ctx context.Context, ix *pkgIndex, path string) []pamRule {
	tpl := pamTemplates + strings.TrimPrefix(path, "/etc/pam.d/")
	f, ok := ix.shipped[tpl]
	if !ok {
		return pamFallback
	}
	b, err := e.Read(ctx, tpl)
	if m, _ := sums(b); err != nil || m != f.sum {
		return pamFallback
	}
	if mid, ok := pamTemplateMiddle(string(b)); ok {
		return mid
	}
	return pamFallback
}

// pamTemplateMiddle lit les règles d'un gabarit entre $<type>_primary et $<type>_additional.
func pamTemplateMiddle(tpl string) ([]pamRule, bool) {
	var mid []pamRule
	in := false
	for _, l := range strings.Split(tpl, "\n") {
		l = strings.TrimSpace(strings.ReplaceAll(l, "\t", " "))
		switch {
		case l == "" || l[0] == '#':
		case strings.HasPrefix(l, "$") && strings.HasSuffix(l, "_primary"):
			in = true
		case strings.HasPrefix(l, "$") && strings.HasSuffix(l, "_additional"):
			return mid, in && len(mid) > 0
		case in:
			_, rest, _ := strings.Cut(l, " ")
			r, ok := parsePamRule(rest)
			if !ok {
				return nil, false
			}
			mid = append(mid, r)
		}
	}
	return nil, false
}

// matches : chaque règle vient d'un profil du bon bloc ; dans le bloc principal, le saut
// success=end est devenu le nombre de règles qui restent avant le repli.
func (p *pamProfiles) matches(sec string, primary, additional []pamRule) bool {
	for i, r := range primary {
		jump := "=" + strconv.Itoa(len(primary)-i)
		if !slices.ContainsFunc(p.primary[sec], func(c pamRule) bool {
			return c.module == r.module && strings.ReplaceAll(c.control, "=end", jump) == r.control
		}) {
			return false
		}
	}
	for _, r := range additional {
		if !slices.Contains(p.additional[sec], r) {
			return false
		}
	}
	return true
}

// sshdClosing : réglages du serveur SSH qui ne peuvent que restreindre l'accès, et les valeurs
// qui restreignent. Tout autre réglage (Match, AuthorizedKeysFile, PermitRootLogin yes…) laisse
// le fichier à regarder.
var sshdClosing = map[string]func(string) bool{
	"passwordauthentication":          isNo,
	"kbdinteractiveauthentication":    isNo,
	"challengeresponseauthentication": isNo,
	"permitemptypasswords":            isNo,
	"x11forwarding":                   isNo,
	"allowagentforwarding":            isNo,
	"allowtcpforwarding":              isNo,
	"permittunnel":                    isNo,
	"permituserenvironment":           isNo,
	"permitrootlogin": func(v string) bool {
		return v == "no" || v == "prohibit-password" || v == "without-password" || v == "forced-commands-only"
	},
	"maxauthtries":   isNumber,
	"maxsessions":    isNumber,
	"logingracetime": func(string) bool { return true },
}

func isNo(v string) bool     { return v == "no" }
func isNumber(v string) bool { _, err := strconv.Atoi(v); return err == nil }

func sshdOnlyCloses(path string, data []byte) (bool, string) {
	var set []string
	for _, l := range strings.Split(string(data), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' {
			continue
		}
		f := strings.Fields(l)
		ok := len(f) == 2 && sshdClosing[strings.ToLower(f[0])] != nil && sshdClosing[strings.ToLower(f[0])](strings.ToLower(f[1]))
		if !ok {
			return false, ""
		}
		set = append(set, f[0]+" "+f[1])
	}
	if len(set) == 0 {
		return false, ""
	}
	r := "ne fait que restreindre l'accès SSH (" + strings.Join(set, ", ") + ")"
	if w := writerOf(path); w != "" {
		r += ", écrit d'ordinaire par " + w
	}
	return true, r
}

// cloud-init donne au compte par défaut de l'image (ubuntu, debian…) sudo sans mot de passe, dans
// un fichier qu'il signe de son nom : une règle par compte, sous « # User rules for <compte> ».
var cloudInitRule = regexp.MustCompile(`^(\S+) ALL=\(ALL(?::ALL)?\) NOPASSWD:ALL$`)

// cloudInitSudoers : la règle que cloud-init écrit au premier démarrage pour son compte par
// défaut (user, lu dans ce que cloud-init a réellement appliqué), et pour lui seul.
func cloudInitSudoers(data []byte, user string) (bool, string) {
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if user == "" || len(lines) == 0 || !strings.HasPrefix(lines[0], "# Created by cloud-init v. ") {
		return false, ""
	}
	owner, rules := "", 0
	for _, l := range lines[1:] {
		l = strings.TrimSpace(l)
		switch {
		case l == "":
		case strings.HasPrefix(l, "# User rules for "):
			owner = strings.TrimPrefix(l, "# User rules for ")
		default:
			m := cloudInitRule.FindStringSubmatch(l)
			if len(m) < 2 || m[1] != owner || owner != user {
				return false, ""
			}
			rules++
		}
	}
	if rules == 0 {
		return false, ""
	}
	return true, "écrit par cloud-init au premier démarrage pour son compte par défaut : " + user + " peut tout faire en root, sans mot de passe"
}

// cloudConfigs : où cloud-init garde la configuration qu'il a appliquée (combined-cloud-config
// depuis sa version 23.4, merged_cfg d'instance-data avant).
var cloudConfigs = []string{"/run/cloud-init/combined-cloud-config.json", cloudInstanceData}

// cloudDefaultUser : le compte par défaut de cloud-init sur cette machine, ou "" si cloud-init
// n'y a pas tourné.
func (e *Env) cloudDefaultUser(ctx context.Context) string {
	for _, p := range cloudConfigs {
		b, err := e.Read(ctx, p)
		if err != nil {
			continue
		}
		var c struct {
			SystemInfo cloudSystemInfo `json:"system_info"`
			Merged     struct {
				SystemInfo cloudSystemInfo `json:"system_info"`
			} `json:"merged_cfg"`
		}
		if json.Unmarshal(b, &c) != nil {
			continue
		}
		if u := cmp.Or(c.SystemInfo.DefaultUser.Name, c.Merged.SystemInfo.DefaultUser.Name); u != "" {
			return u
		}
	}
	return ""
}

type cloudSystemInfo struct {
	DefaultUser struct {
		Name string `json:"name"`
	} `json:"default_user"`
}

// k3s : son script d'installation (get.k3s.io) écrit l'unité et son fichier d'environnement.
// L'unité est reconnue si chacune de ses lignes est celle du script : clés d'une liste fermée,
// aucun Environment= (LD_PRELOAD…), les seuls fichiers d'environnement du script, les
// préparatifs du script et un seul ExecStart de /usr/local/bin/k3s server ou agent.
var (
	k3sUnits = map[string]bool{"/etc/systemd/system/k3s.service": true, "/etc/systemd/system/k3s-agent.service": true}
	// k3sEnvFiles : les fichiers d'environnement que l'unité charge (suivis : demarrage, systemd).
	k3sEnvFiles = map[string]bool{
		"/etc/systemd/system/k3s.service.env": true, "/etc/systemd/system/k3s-agent.service.env": true,
		"/etc/default/k3s": true, "/etc/default/k3s-agent": true, "/etc/sysconfig/k3s": true, "/etc/sysconfig/k3s-agent": true,
	}
	k3sPre = map[string]bool{
		`/bin/sh -xc '! /usr/bin/systemctl is-enabled --quiet nm-cloud-setup.service 2>/dev/null'`: true,
		"-/sbin/modprobe br_netfilter": true,
		"-/sbin/modprobe overlay":      true,
	}
	k3sKeys = map[string]bool{
		"Documentation": true, "Wants": true, "After": true, "Type": true, "KillMode": true, "Delegate": true,
		"LimitNOFILE": true, "LimitNPROC": true, "LimitCORE": true, "TasksMax": true, "TimeoutStartSec": true,
		"Restart": true, "RestartSec": true, "WantedBy": true,
	}
	k3sEnvFile = map[string]bool{
		"-/etc/default/%N": true, "-/etc/sysconfig/%N": true,
		"-/etc/systemd/system/k3s.service.env": true, "-/etc/systemd/system/k3s-agent.service.env": true,
	}
)

func k3sUnit(data []byte) (bool, string) {
	mode, described := "", false
	for _, l := range unitLines(data) {
		k, v, _ := strings.Cut(l, "=")
		switch {
		case k == "ExecStart" && mode == "":
			mode = k3sStart(v)
			if mode == "" {
				return false, ""
			}
		case !k3sLine(k, v):
			return false, "" // Environment=, ExecStartPost=, une autre clé : à regarder
		case k == k3sDescriptionKey:
			described = true
		}
	}
	if mode == "" || !described {
		return false, ""
	}
	return true, "écrite par le script d'installation de k3s : ne lance que /usr/local/bin/k3s " + mode + " (le programme k3s lui-même n'est pas vérifié)"
}

// unitLines : les lignes utiles d'une unité systemd (suites de ligne jointes, sans
// commentaire ni en-tête de section).
func unitLines(data []byte) []string {
	var out []string
	for _, l := range strings.Split(strings.ReplaceAll(string(data), "\\\n", " "), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' || (l[0] == '[' && strings.HasSuffix(l, "]")) {
			continue
		}
		out = append(out, l)
	}
	return out
}

const (
	k3sDescriptionKey = "Description"
	k3sDescription    = "Lightweight Kubernetes"
)

// k3sLine : une ligne de l'unité, hors ExecStart, telle que l'écrit le script.
func k3sLine(k, v string) bool {
	switch k {
	case k3sDescriptionKey:
		return v == k3sDescription
	case "User":
		return v == rootUser
	case "EnvironmentFile":
		return k3sEnvFile[v]
	case "ExecStartPre":
		return k3sPre[v]
	}
	return k3sKeys[k]
}

// k3sStart : le mode (server ou agent) d'un ExecStart qui ne lance que /usr/local/bin/k3s.
func k3sStart(v string) string {
	f := strings.Fields(v)
	if len(f) < 2 || f[0] != "/usr/local/bin/k3s" || (f[1] != "server" && f[1] != "agent") || strings.ContainsAny(v, ";|&$`<>") {
		return ""
	}
	return f[1]
}

// k3sEnvVars : les variables qu'un fichier d'environnement de k3s peut porter, hors K3S_*.
var k3sEnvVars = map[string]bool{
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "NO_PROXY": true, "CONTAINERD_HTTP_PROXY": true, "CONTAINERD_HTTPS_PROXY": true, "CONTAINERD_NO_PROXY": true,
}

// k3sEnv : un fichier d'environnement de k3s qui ne porte que ses variables (K3S_TOKEN…, proxy) :
// pas de LD_PRELOAD ni d'autre variable qui change ce que charge le service. Les valeurs ne
// sont jamais lues au-delà de leur nom (le jeton est un secret).
func k3sEnv(data []byte) (bool, string) {
	n := 0
	for _, l := range strings.Split(string(data), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' {
			continue
		}
		k, _, ok := strings.Cut(l, "=")
		k = strings.TrimSpace(strings.TrimPrefix(k, "export "))
		if !ok || (!strings.HasPrefix(k, "K3S_") && !k3sEnvVars[strings.ToUpper(k)]) {
			return false, ""
		}
		n++
	}
	return true, fmt.Sprintf("variables de k3s écrites par son script d'installation (%d, K3S_* et proxy), sans LD_PRELOAD ni autre variable", n)
}

// argonisUnit : une unité d'Argonis lui-même (argonis-web, argonis-collector,
// argonis-secondary), reconnue si elle est identique, octet pour octet, à celle que son
// installation écrit (deploy/systemd, embarqué dans ce binaire). Modifiée à la main, ou d'une
// autre version d'Argonis, elle reste à regarder.
func argonisUnit(path string, data []byte) (bool, string) {
	name := path[strings.LastIndexByte(path, '/')+1:]
	want, err := fs.ReadFile(systemd.Files, name)
	if err != nil || !strings.HasSuffix(name, ".service") || !bytes.Equal(want, data) {
		return false, ""
	}
	return true, "unité d'Argonis, identique à celle qu'écrit son installation"
}
