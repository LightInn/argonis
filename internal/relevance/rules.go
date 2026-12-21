package relevance

import (
	"regexp"
	"strings"
)

// isKernel : fichiers du noyau Linux d'une distribution (paquet source).
func isKernel(pkg string) bool {
	p := strings.ToLower(pkg)
	return p == "linux" || strings.HasPrefix(p, "linux-") || p == "kernel" || p == "kernel-headers"
}

// systemTools sont des outils de la couche de base des images (paquets sources
// Debian/Ubuntu/Alpine) qu'une application n'invoque normalement pas. Les
// bibliothèques liées par les programmes (openssl, zlib, glibc, libxml2…) n'y
// figurent volontairement pas : une application peut les charger.
var systemTools = byPackage(map[string][]string{
	"interpréteur de dpkg":      {"perl"},
	"archivage":                 {"tar", "cpio", "unzip", "zip"},
	"outil de patch":            {"patch"},
	"compression":               {"gzip", "bzip2", "xz-utils"},
	"utilitaires":               {"findutils", "diffutils", "coreutils", "grep", "sed", "gawk", "procps", "debianutils", "busybox", "mawk", "sensible-utils", "ucf", "lsb"},
	"pager":                     {"less"},
	"utilitaires système":       {"util-linux"},
	"gestion des comptes":       {"shadow"},
	"authentification locale":   {"pam"},
	"élévation de droits":       {"sudo"},
	"connexion locale":          {"login"},
	"systèmes de fichiers":      {"e2fsprogs"},
	"montage":                   {"mount"},
	"init":                      {"systemd", "sysvinit", "init-system-helpers"},
	"gestion des périphériques": {"udev"},
	"bus local":                 {"dbus"},
	"terminal":                  {"ncurses"},
	"signature de paquets":      {"gnupg2", "gnupg", "gpgv"},
	"gestionnaire de paquets":   {"apt", "dpkg", "apk-tools"},
	"client git":                {"git"},
	useToolchain:                {"binutils", "make-dfsg", "make", "build-essential"},
	"shell":                     {"bash", "dash"},
	"pare-feu":                  {"iptables"},
	"éditeur":                   {"nano", "vim"},
	"documentation":             {"man-db", "groff", "texinfo"},
	"données":                   {"tzdata"},
	"certificats":               {"ca-certificates"},
})

// byPackage inverse une liste « usage → paquets » en « paquet → usage ».
func byPackage(groups map[string][]string) map[string]string {
	out := map[string]string{}
	for use, pkgs := range groups {
		for _, p := range pkgs {
			out[p] = use
		}
	}
	return out
}

func systemTool(pkg string) (string, bool) {
	p := strings.ToLower(pkg)
	if why, ok := systemTools[p]; ok {
		return why, true
	}
	if strings.HasPrefix(p, "gcc") || strings.HasPrefix(p, "g++") || strings.HasPrefix(p, "binutils") {
		return useToolchain, true
	}
	return "", false
}

// minorFeatures : pour quelques bibliothèques massivement présentes, les fonctionnalités
// annexes dont la faille doit parler pour être jugée hors d'atteinte. Une faille qui ne
// cite aucune de ces fonctionnalités (HTTP, TLS, analyse du cœur…) reste pertinente.
var minorFeatures = map[string][]featureRule{
	"curl": {
		{"FTP, SFTP, SCP ou TFTP dans curl", `\b(s?ftp|scp|tftp)\b`},
		{"SMB, Telnet, LDAP ou un autre protocole rare de curl", `\b(smb|telnet|gopher|dict|rtsp|mqtt|ldaps?)\b`},
		{"IMAP, POP3 ou SMTP dans curl", `\b(imaps?|pop3s?|smtps?)\b`},
		{"l'authentification NTLM ou Kerberos de curl", `\b(ntlm|kerberos|gss-?api|spnego|negotiate)\b`},
		{"un moteur TLS de curl autre qu'OpenSSL", `\b(schannel|wolfssl|mbedtls|gnutls|secure ?transport|bearssl|rustls)\b`},
		{"l'outil en ligne de commande curl", `(--[a-z][a-z-]{2,}|curl (command[- ]line )?(tool|utility)|command[- ]line tool|\.netrc|netrc)`},
		{"une option rare de libcurl", `\bCURLOPT_(?:[A-Z_]+)\b`},
	},
	"openssl": {
		{"PKCS#12, CMS ou S/MIME d'OpenSSL", `(pkcs ?#?12|\bcms\b|s/mime|smime)`},
		{"un algorithme rare d'OpenSSL (SM2, DSA…)", `\b(sm2|sm3|sm4|dsa)\b`},
		{"l'outil en ligne de commande openssl", `(command[- ]line|openssl (app|tool|x509|s_client|speed)|c_rehash)`},
	},
	"glibc": {
		{"iconv de la glibc", `\b(iconv|gconv)\b`},
		{"nscd de la glibc", `\bnscd\b`},
		{"les variables du chargeur de la glibc", `(glibc_tunables|ld_library_path|ld\.so)`},
	},
	pkgPython: {
		{"un module rare de Python (tkinter, ftplib…)", `\b(idle|tkinter|turtle|ftplib|telnetlib|nntplib|poplib|imaplib|ensurepip|distutils|http\.server|wsgiref|xmlrpc)\b`},
	},
	"libxml2": {
		{"les outils xmllint et xmlcatalog", `\b(xmllint|xmlcatalog)\b`},
	},
	"sqlite3": {
		{"une extension rare de SQLite", `\b(fts3|fts5|rtree|dbstat|shell|sqlite3 command[- ]line|sqlite3_analyzer)\b`},
	},
}

type featureRule struct {
	label string
	re    string
}

var featureRes = func() map[string][]struct {
	label string
	re    *regexp.Regexp
} {
	out := map[string][]struct {
		label string
		re    *regexp.Regexp
	}{}
	for pkg, rules := range minorFeatures {
		for _, r := range rules {
			out[pkg] = append(out[pkg], struct {
				label string
				re    *regexp.Regexp
			}{r.label, regexp.MustCompile(`(?i)` + r.re)})
		}
	}
	return out
}()

// coreRe repère une faille qui touche le cœur de la bibliothèque : on ne la juge alors
// jamais annexe, même si elle cite aussi une fonctionnalité rare.
var coreRe = regexp.MustCompile(`(?i)\b(http/?[123]?|https|tls|ssl handshake|certificate verification|x\.?509 (name|certificate) (constraints|validation)|remote code execution)\b`)

// minorFeature renvoie la fonctionnalité annexe visée par la faille, si le texte n'en
// cite que de telles.
func minorFeature(pkg, text string) (string, bool) {
	name := featureName(pkg)
	for _, r := range featureRes[name] {
		if m := r.re.FindString(text); m != "" {
			// « HTTP » ou « TLS » dans le texte : la faille touche le cœur de la bibliothèque.
			if coreRe.MatchString(stripFeature(text, m)) && name != pkgPython {
				return "", false
			}
			return r.label, true
		}
	}
	return "", false
}

func featureName(pkg string) string {
	name := strings.ToLower(pkg)
	if i := strings.IndexAny(name, "0123456789"); i > 0 && name[:i] == "python" {
		name = pkgPython
	}
	return name
}

// hasMinorFeatures indique si le paquet a des fonctionnalités annexes connues : sinon
// inutile d'assembler le texte de la faille pour minorFeature.
func hasMinorFeatures(pkg string) bool { return len(featureRes[featureName(pkg)]) > 0 }

// NeedsDetails : les règles de ce paquet lisent les détails de la faille (Input.Details).
// Pour les autres, Assess n'en a pas besoin dès que OtherPlatform et Disputed sont fournis.
func NeedsDetails(ecosystem, pkg string) bool {
	return hasMinorFeatures(pkg) || hasSurfaceRule(ecosystem, pkg)
}

var urlRe = regexp.MustCompile(`https?://\S+`)

// stripFeature retire la fonctionnalité repérée avant de chercher une mention du cœur
// (un « http » dans une URL d'exemple ne doit pas compter).
func stripFeature(text, m string) string {
	text = urlRe.ReplaceAllString(text, " ")
	return strings.Replace(text, m, " ", 1)
}

// toolingLocations : chemins où des paquets applicatifs appartiennent en réalité à un
// outil de build embarqué dans l'image (npm, corepack, pip, setuptools…).
var toolingLocations = []struct{ frag, label string }{
	{"/node_modules/npm/", npm},
	{"/node_modules/corepack/", "corepack"},
	{"/node_modules/yarn/", yarn},
	{"/_vendor/", "un paquet vendored de pip/setuptools"},
	{"/site-packages/pip/", "pip"},
	{"/site-packages/setuptools/", "setuptools"},
	{"/site-packages/wheel/", "wheel"},
	{"/cmd/go/testdata/", "des données de test de Go"},
	{"/testdata/", "des données de test"},
	{"/fixtures/", "des données de test"},
}

// nodePlatform : paquets npm d'un binaire précompilé par plateforme (« @esbuild/linux-x64 »).
var nodePlatform = regexp.MustCompile(`^(linux|darwin|win32|windows|freebsd|openbsd|netbsd|sunos|android|aix|wasm|wasi)(-|$)`)

// npmBuildTools : paquets npm qui livrent un binaire Go d'outillage de build, vérifiés un à
// un. Les autres binaires Go livrés par npm ne sont pas présumés hors d'atteinte : cloudflared,
// par exemple, s'installe par npm et tourne en démon (tunnel) à côté de l'application.
var npmBuildTools = map[string]bool{"esbuild": true, "lefthook": true, "@evilmartians/lefthook": true}

// NpmBuildTool : le paquet npm (vu par NodeModulesTool) est un outil de build connu.
func NpmBuildTool(pkg string) bool { return npmBuildTools[pkg] }

// NodeModulesTool : le paquet npm qui livre un binaire compilé trouvé sous node_modules
// (« esbuild » pour node_modules/@esbuild/linux-x64/bin/esbuild ou esbuild-linux-64, y compris
// dans le magasin de pnpm). Faux si un exemplaire est ailleurs. Un tel binaire Go vient tout
// compilé de l'éditeur du paquet npm : il se met à jour par npm, il ne se recompile pas.
func NodeModulesTool(locs []string) (string, bool) {
	name := ""
	for _, l := range locs {
		i := strings.LastIndex("/"+l, "/node_modules/")
		if i < 0 {
			return "", false
		}
		parts := strings.Split(("/" + l)[i+len("/node_modules/"):], "/")
		pkg := parts[0]
		if strings.HasPrefix(pkg, "@") && len(parts) > 1 {
			if nodePlatform.MatchString(parts[1]) {
				pkg = strings.TrimPrefix(pkg, "@")
			} else {
				pkg += "/" + parts[1]
			}
		} else if i := strings.Index(pkg, "-"); i > 0 && npmBuildTools[pkg[:i]] && nodePlatform.MatchString(pkg[i+1:]) {
			pkg = pkg[:i] // paquet par plateforme sans portée : esbuild-linux-64, lefthook-linux-x64
		}
		if name == "" {
			name = pkg
		}
	}
	return name, name != ""
}

func toolingLocation(locs []string) (string, bool) {
	if len(locs) == 0 {
		return "", false
	}
	label := ""
	for _, l := range locs { // tous les exemplaires doivent être dans un outil
		ok := false
		if !strings.HasPrefix(l, "/") {
			l = "/" + l
		}
		for _, t := range toolingLocations {
			if strings.Contains(l, t.frag) {
				ok, label = true, t.label
				break
			}
		}
		if !ok {
			return "", false
		}
	}
	return label, true
}

// daemonSources : paquets sources (Debian, Ubuntu, Alpine…) qui fournissent d'ordinaire un
// service réseau. Tant que les services qui écoutent sur l'hôte ne sont pas relevés, leurs
// failles sans correctif ne sont jamais présumées hors d'atteinte.
var daemonSources = map[string]bool{
	"openssh": true, "dropbear": true, "nginx": true, "apache2": true, "httpd": true, "lighttpd": true, "haproxy": true,
	"caddy": true, "traefik": true, "varnish": true, "squid": true, "mariadb": true, "redis": true, "valkey": true,
	"memcached": true, "mongodb": true, "samba": true, "bind9": true, "bind": true, "unbound": true, "dnsmasq": true,
	"knot": true, "pdns": true, "postfix": true, "exim4": true, "sendmail": true, "dovecot": true, "openldap": true,
	"openvpn": true, "strongswan": true, "libreswan": true, "cups": true, "avahi": true, "isc-dhcp": true, "isc-kea": true,
	"nfs-utils": true, "rpcbind": true, "vsftpd": true, "proftpd-dfsg": true, "pure-ftpd": true, "docker.io": true,
	"containerd": true, "libvirt": true, "qemu": true, "net-snmp": true, "ntp": true, "ntpsec": true, "chrony": true,
	"xrdp": true, "tigervnc": true, "cockpit": true, "rabbitmq-server": true, "erlang": true, "keepalived": true,
	"frr": true, "bird2": true, "coturn": true, "asterisk": true, "mosquitto": true, "nodejs": true, "zabbix": true,
	"krb5": true, "freeradius": true, "tor": true, "minidlna": true, "transmission": true, "nut": true,
}

// daemonPrefixes : familles versionnées (postgresql-17, mysql-8.0, php8.4, tomcat10…).
var daemonPrefixes = regexp.MustCompile(`^(postgresql(-\d+)?|mysql(-[\d.]+)?|percona|php[\d.]*|tomcat\d*|jetty\d*|influxdb|elasticsearch|opensearch|grafana|prometheus)$`)

// DaemonSource : le paquet source fournit d'ordinaire un service réseau (voir daemonSources).
func DaemonSource(pkg string) bool { return daemonSource(pkg) }

func daemonSource(pkg string) bool {
	p := strings.ToLower(pkg)
	return daemonSources[p] || daemonPrefixes.MatchString(p)
}

// possibleDaemon : le paquet peut porter un service réseau. Non quand on sait que sa partie
// serveur n'est pas installée (qemu-utils sans qemu-system, openssh-client sans
// openssh-server : voir surfaceRules, Debian et Ubuntu seulement).
func possibleDaemon(in Input) bool {
	if !daemonSource(in.Package) {
		return false
	}
	if in.Facts.Binaries == nil || !hasSurfaceRule(in.Ecosystem, in.Package) {
		return true
	}
	r, _ := surfaceRuleOf(in.Package)
	for _, b := range in.Facts.Binaries {
		if r.carriers.MatchString(strings.ToLower(b)) {
			return true
		}
	}
	return false
}

// surfaceRule : dans un paquet source qui produit plusieurs paquets binaires, la partie
// qui porte la surface d'attaque d'une faille. Une faille dont le texte vise cette partie
// (touches) sans citer aussi une partie présente ailleurs (spares) ne concerne pas une
// machine où aucun des paquets binaires porteurs (carriers) n'est installé. Seules les
// paires vérifiées à la main figurent ici : on n'en déduit rien pour les autres paquets.
type surfaceRule struct {
	part     string         // ce qui porte la faille, pour le texte de la raison
	carriers *regexp.Regexp // paquets binaires qui contiennent cette partie
	touches  *regexp.Regexp // la faille vise cette partie
	spares   *regexp.Regexp // … mais cite aussi une partie livrée par d'autres paquets binaires
}

var surfaceRules = map[string]surfaceRule{
	// qemu-utils (qemu-img, qemu-nbd) et qemu-block-extra lisent des images disque ;
	// l'émulation des périphériques d'une machine virtuelle n'est que dans qemu-system-*
	// et qemu-user*.
	"qemu": {
		part:     "l'émulateur (qemu-system)",
		carriers: regexp.MustCompile(`^qemu-(system|user|kvm)`),
		touches:  regexp.MustCompile(`(?i)\b(guest|emulat\w*|device model|virtio|vhost(-user)?|hw/\S+|nic|e1000e?|rtl8139|pcnet|rocker|[xeo]hci|usb|scsi|megasas|vga|virtfs|9pfs|ahci|sdhci|floppy|fdc|pci|vnc|spice|slirp|tcg|kvm|hypervisor|vm escape)\b`),
		spares:   regexp.MustCompile(`(?i)\b(qemu-img|qemu-nbd|qemu-io|qemu-storage-daemon|qcow2?|vmdk|vdi|vhdx?|vpc|parallels|dmg|block (driver|layer)|disk image|image file|nbd|qemu-ga|guest agent)\b`),
	},
	// openssh-client seul : pas de démon sshd.
	"openssh": {
		part:     "le serveur SSH (sshd)",
		carriers: regexp.MustCompile(`^openssh-server$`),
		touches:  regexp.MustCompile(`(?i)\bsshd\b|\bssh server\b|\bserver[- ]side\b`),
		spares:   regexp.MustCompile(`(?i)\b(ssh client|client[- ]side|ssh\(1\)|ssh-agent|ssh-keygen|ssh-add|ssh-keyscan|ssh-keysign|scp|sftp)\b`),
	},
	// samba-libs, libsmbclient, smbclient : la partie cliente, pas le serveur de fichiers ni le DC.
	"samba": {
		part:     "le serveur Samba (smbd)",
		carriers: regexp.MustCompile(`^samba(-ad-dc)?$`),
		touches:  regexp.MustCompile(`(?i)\b(smbd|nmbd|samba (as an )?(ad )?dc|ad dc|domain controller|file server|print server|smb server)\b`),
		spares:   regexp.MustCompile(`(?i)\b(libsmbclient|smbclient|client library|winbindd?|cifs)\b`),
	},
	// libmariadb3 et mariadb-client viennent du même paquet source que le serveur.
	"mariadb": {
		part:     "le serveur MariaDB (mariadbd)",
		carriers: regexp.MustCompile(`^mariadb-server`),
		touches:  regexp.MustCompile(`(?i)\bserver\b`),
		spares:   regexp.MustCompile(`(?i)\b(client|libmariadb|connector|mariadb-dump|mysqldump)\b`),
	},
}

// postgresqlSource : postgresql-17 produit aussi libpq5 et postgresql-client-17.
var postgresqlSource = regexp.MustCompile(`^postgresql-\d+$`)

var postgresqlRule = surfaceRule{
	part:     "le serveur PostgreSQL",
	carriers: regexp.MustCompile(`^postgresql-\d+$`),
	touches:  regexp.MustCompile(`(?i)\b(server|sql|query|database user|superuser|privilege)\b`),
	spares:   regexp.MustCompile(`(?i)\b(libpq|psql|pg_dump|pg_dumpall|pg_restore|pg_basebackup|pg_upgrade|ecpg|client (application|program|library|tool)s?)\b`),
}

func surfaceRuleOf(pkg string) (surfaceRule, bool) {
	p := strings.ToLower(pkg)
	if r, ok := surfaceRules[p]; ok {
		return r, true
	}
	if postgresqlSource.MatchString(p) {
		return postgresqlRule, true
	}
	return surfaceRule{}, false
}

// hasSurfaceRule : inutile d'assembler le texte de la faille sinon. Les noms de paquets
// binaires des règles sont ceux de Debian et d'Ubuntu, vérifiés à la main : ailleurs
// (Alpine livre le serveur MariaDB dans le paquet binaire mariadb, Fedora samba-dc…),
// rien n'est conclu.
func hasSurfaceRule(ecosystem, pkg string) bool {
	base, _, _ := strings.Cut(ecosystem, ":")
	switch strings.ToLower(base) {
	case debian, ubuntu:
	default:
		return false
	}
	_, ok := surfaceRuleOf(pkg)
	return ok
}

// surfaceMissing renvoie la partie visée par la faille quand aucun des paquets binaires
// installés ne la contient.
func surfaceMissing(pkg string, binaries []string, text string) (string, bool) {
	r, ok := surfaceRuleOf(pkg)
	if !ok || len(binaries) == 0 {
		return "", false
	}
	for _, b := range binaries {
		if r.carriers.MatchString(strings.ToLower(b)) {
			return "", false
		}
	}
	if !r.touches.MatchString(text) || r.spares.MatchString(text) {
		return "", false
	}
	return r.part, true
}

// Littéraux du paquet, nommés une fois.
const (
	useToolchain = "chaîne de compilation" // outils de construction, absents à l'exécution
	pkgPython    = "python3"               // paquet source de Python
)
