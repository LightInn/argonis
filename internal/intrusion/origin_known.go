package intrusion

import (
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Fichiers qu'aucun paquet ne livre tels quels, mais dont on prouve la provenance par leur
// contenu : chaque règle n'accepte qu'une forme exacte, et tout écart (une ligne en plus, une
// option qui ouvre au lieu de fermer) laisse le fichier « à regarder ».

// knownWriter dit si le fichier path est l'œuvre reconnaissable d'un outil de la machine.
func (e *Env) knownWriter(ctx context.Context, ix *pkgIndex, path string, data []byte) (bool, string) {
	switch {
	case strings.HasPrefix(path, "/etc/pam.d/common-"):
		return e.pamGenerated(ctx, ix, path, data)
	case strings.HasPrefix(path, "/etc/ssh/sshd_config.d/"):
		return sshdOnlyCloses(path, data)
	case path == "/etc/sudoers.d/90-cloud-init-users":
		return cloudInitSudoers(data)
	case path == "/etc/systemd/system/k3s.service" || path == "/etc/systemd/system/k3s-agent.service":
		return k3sUnit(data)
	}
	return false, ""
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
	deny := slices.Index(rules, pamRule{"requisite", "pam_deny.so"})
	if deny < 0 || deny+1 >= len(rules) || rules[deny+1] != (pamRule{"required", "pam_permit.so"}) {
		return false, ""
	}
	primary, additional := rules[:deny], rules[deny+2:]
	if len(primary) == 1 && primary[0] == (pamRule{"[default=1]", "pam_permit.so"}) {
		primary = nil // aucun module principal : pam-auth-update saute le repli
	}
	prof := e.loadPamProfiles(ctx, ix)
	if !prof.matches(sec, primary, additional) {
		return false, ""
	}
	return true, "écrit par pam-auth-update à partir des profils des paquets (" + strings.Join(prof.pkgs, ", ") + "), sans règle ajoutée"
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

func cloudInitSudoers(data []byte) (bool, string) {
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "# Created by cloud-init v. ") {
		return false, ""
	}
	var users []string
	owner := ""
	for _, l := range lines[1:] {
		l = strings.TrimSpace(l)
		switch {
		case l == "":
		case strings.HasPrefix(l, "# User rules for "):
			owner = strings.TrimPrefix(l, "# User rules for ")
		default:
			m := cloudInitRule.FindStringSubmatch(l)
			if len(m) < 2 || m[1] != owner {
				return false, ""
			}
			users = append(users, owner)
		}
	}
	if len(users) == 0 {
		return false, ""
	}
	return true, "écrit par cloud-init au premier démarrage : " + strings.Join(users, ", ") + " peut tout faire en root, sans mot de passe"
}

// k3s : son script d'installation (get.k3s.io) écrit l'unité. Elle est reconnue si elle ne lance
// que /usr/local/bin/k3s (server ou agent, avec ses options) et les préparatifs du script.
var k3sPre = map[string]bool{
	`/bin/sh -xc '! /usr/bin/systemctl is-enabled --quiet nm-cloud-setup.service 2>/dev/null'`: true,
	"-/sbin/modprobe br_netfilter": true,
	"-/sbin/modprobe overlay":      true,
}

func k3sUnit(data []byte) (bool, string) {
	unit := strings.ReplaceAll(string(data), "\\\n", " ")
	if !strings.Contains(unit, "\nDescription=Lightweight Kubernetes\n") {
		return false, ""
	}
	mode := ""
	for _, l := range strings.Split(unit, "\n") {
		l = strings.TrimSpace(l)
		k, v, _ := strings.Cut(l, "=")
		switch {
		case !strings.HasPrefix(k, "Exec"):
		case k == "ExecStartPre" && k3sPre[v]:
		case k == "ExecStart" && mode == "":
			f := strings.Fields(v)
			if len(f) < 2 || f[0] != "/usr/local/bin/k3s" || (f[1] != "server" && f[1] != "agent") || strings.ContainsAny(v, ";|&$`<>") {
				return false, ""
			}
			mode = f[1]
		default:
			return false, ""
		}
	}
	if mode == "" {
		return false, ""
	}
	return true, "écrite par le script d'installation de k3s : ne lance que /usr/local/bin/k3s " + mode + " (le programme k3s lui-même n'est pas vérifié)"
}
