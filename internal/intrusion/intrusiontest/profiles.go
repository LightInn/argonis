package intrusiontest

import (
	"cmp"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// Profiles : les machines neuves types, telles que le premier passage les lit. Leurs
// arborescences suivent celles des vraies : base de dpkg et md5sums des paquets, fichiers de
// PAM écrits par pam-auth-update, traces de cloud-init, état de Docker, unité de k3s.
func Profiles() []Profile {
	return []Profile{
		{"debian13", "Debian 13 installée depuis l'image officielle (installation minimale, serveur SSH)", Debian13},
		{"debian13-cloud", "Debian 13 chez un hébergeur (image cloud, cloud-init, root par clé)", Debian13Cloud},
		{"ubuntu2404", "Ubuntu 24.04 chez un hébergeur (image cloud, compte ubuntu)", Ubuntu2404},
		{"coolify", "Hôte Coolify (Ubuntu 24.04, Docker, Coolify, une base publiée)", CoolifyHost},
		{"k3s", "Nœud k3s (Ubuntu 24.04, k3s installé par son script)", K3sNode},
	}
}

// Profile : une machine type.
type Profile struct {
	Name, Title string
	Build       func() *Machine
}

// AdminKey : la clé de l'administrateur, dans tous les profils.
var AdminKey = PubKey(7, "admin@poste")

// builder fabrique une machine Debian ou Ubuntu : fichiers, base de dpkg, md5sums.
type builder struct {
	files   map[string]string
	pkgs    map[string]*builtPkg
	journal []string
}

type builtPkg struct{ conf, md5 []string }

func newBuilder() *builder {
	return &builder{files: map[string]string{}, pkgs: map[string]*builtPkg{}}
}

func (b *builder) pkg(name string) *builtPkg {
	p, ok := b.pkgs[name]
	if !ok {
		p = &builtPkg{}
		b.pkgs[name] = p
	}
	return p
}

// conffile : un fichier de configuration du paquet, tel qu'il l'a livré.
func (b *builder) conffile(pkg, path string) {
	content := "# " + path + ", livré par " + pkg + "\n"
	b.files[path] = content
	b.pkg(pkg).conf = append(b.pkg(pkg).conf, path+" "+md5hex(content))
}

// ship : un fichier livré par le paquet, noté dans ses md5sums.
func (b *builder) ship(pkg, path, content string) {
	b.files[path] = content
	b.pkg(pkg).md5 = append(b.pkg(pkg).md5, md5hex(content)+"  "+strings.TrimPrefix(path, "/"))
}

// unit : une unité livrée dans /usr/lib/systemd/system ; links : ses noms dans
// /etc/systemd/system (alias activés : des liens, lus comme le fichier visé).
func (b *builder) unit(pkg, name, content string, links ...string) {
	b.ship(pkg, "/usr/lib/systemd/system/"+name, content)
	for _, l := range links {
		b.files["/etc/systemd/system/"+l] = content
	}
}

func (b *builder) machine() *Machine {
	names := make([]string, 0, len(b.pkgs))
	for n := range b.pkgs {
		names = append(names, n)
	}
	sort.Strings(names)
	var st strings.Builder
	for _, n := range names {
		p := b.pkgs[n]
		fmt.Fprintf(&st, "Package: %s\nStatus: install ok installed\nArchitecture: amd64\n", n)
		if len(p.conf) > 0 {
			st.WriteString("Conffiles:\n")
			for _, c := range p.conf {
				st.WriteString(" " + c + "\n")
			}
		}
		st.WriteString("\n")
		if len(p.md5) > 0 {
			b.files["/var/lib/dpkg/info/"+n+".md5sums"] = strings.Join(p.md5, "\n") + "\n"
		}
	}
	b.files["/var/lib/dpkg/status"] = st.String()
	b.files["/var/log/journal/4f0c2a/system.journal"] = "(journal binaire)"
	return NewMachine(b.files, b.journal...)
}

// accounts écrit passwd, shadow et group : comptes système (verrouillés, sans shell), puis
// les comptes de connexion (shell bash) et leur mot de passe (« ! » : verrouillé).
func (b *builder) accounts(system, login, groups []string, passwords map[string]string) {
	var pw, sh strings.Builder
	for _, l := range append(append([]string{}, system...), login...) {
		pw.WriteString(l + "\n")
		name, _, _ := strings.Cut(l, ":")
		p := "*"
		if v, ok := passwords[name]; ok {
			p = v
		}
		sh.WriteString(name + ":" + p + ":20000:0:99999:7:::\n")
	}
	b.files["/etc/passwd"] = pw.String()
	b.files["/etc/shadow"] = sh.String()
	b.files["/etc/group"] = strings.Join(groups, "\n") + "\n"
}

// Protocoles et adresses des sockets.
const (
	tcp4, tcp6, udp4, udp6 = "tcp", "tcp6", "udp", "udp6"
	any4, any6, lo4        = "0.0.0.0", "::", "127.0.0.1"
)

// Sockets en écoute, au format de /proc/net.
type sock struct {
	proto string // tcp, tcp6, udp, udp6
	ip    string
	port  int
}

func (b *builder) listen(socks ...sock) {
	head := map[string]string{
		tcp4: "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
		udp4: "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n",
	}
	body := map[string]*strings.Builder{}
	for _, f := range []string{tcp4, tcp6, udp4, udp6} {
		body[f] = &strings.Builder{}
	}
	for i, s := range socks {
		state := "0A"
		if strings.HasPrefix(s.proto, udp4) {
			state = "07"
		}
		fmt.Fprintf(body[s.proto], "%4d: %s:%04X %s:0000 %s 00000000:00000000 00:00000000 00000000     0        0 %d 1\n",
			i, procIP(s.ip), s.port, strings.Repeat("0", len(procIP(s.ip))), state, 1000+i)
	}
	for f, w := range body {
		b.files["/proc/net/"+f] = head[strings.TrimSuffix(f, "6")] + w.String()
	}
}

// procIP écrit une adresse comme /proc/net : chaque mot de 32 bits en petit-boutiste.
func procIP(s string) string {
	ip := net.ParseIP(s)
	raw := ip.To4()
	if raw == nil {
		raw = ip.To16()
	}
	var out strings.Builder
	for w := 0; w < len(raw); w += 4 {
		fmt.Fprintf(&out, "%02X%02X%02X%02X", raw[w+3], raw[w+2], raw[w+1], raw[w])
	}
	return out.String()
}

// Comptes système d'une Debian minimale.
var debianSystem = strings.Split(strings.TrimSpace(passwd), "\n")

// Comptes système qu'ajoute une image cloud d'Ubuntu 24.04.
var ubuntuSystem = append(append([]string{}, debianSystem...),
	"systemd-resolve:x:996:996:systemd Resolver:/:/usr/sbin/nologin",
	"dhcpcd:x:100:65534:DHCP Client Daemon,,,:/usr/lib/dhcpcd:/bin/false",
	"syslog:x:102:102::/nonexistent:/usr/sbin/nologin",
	"uuidd:x:103:103::/run/uuidd:/usr/sbin/nologin",
	"tcpdump:x:104:105::/nonexistent:/usr/sbin/nologin",
	"tss:x:105:106:TPM software stack,,,:/var/lib/tpm:/bin/false",
	"landscape:x:106:108::/var/lib/landscape:/usr/sbin/nologin",
	"fwupd-refresh:x:989:989:Firmware update daemon:/var/lib/fwupd:/usr/sbin/nologin",
	"polkitd:x:988:988:User for polkitd:/:/usr/sbin/nologin",
	"pollinate:x:107:1::/var/cache/pollinate:/bin/false",
)

// debianGroups : les groupes d'une Debian minimale, user mis là où l'installateur met le
// premier compte (vide : aucun compte de connexion).
func debianGroups(user string) []string {
	g := strings.Split(strings.TrimSpace(fmt.Sprintf(groups, user)), "\n")
	if user != "" {
		return g
	}
	return g[:len(g)-1] // sans le groupe personnel
}

// Fichiers de PAM : profils livrés par les paquets (/usr/share/pam-configs) et fichiers
// common-* tels que pam-auth-update les écrit.
const (
	pamUnixProfile = `Name: Unix authentication
Default: yes
Priority: 256
Auth-Type: Primary
Auth:
	[success=end default=ignore]	pam_unix.so nullok try_first_pass
Auth-Initial:
	[success=end default=ignore]	pam_unix.so nullok
Account-Type: Primary
Account:
	[success=end new_authtok_reqd=done default=ignore]	pam_unix.so
Account-Initial:
	[success=end new_authtok_reqd=done default=ignore]	pam_unix.so
Session-Type: Additional
Session:
	required	pam_unix.so
Session-Initial:
	required	pam_unix.so
Password-Type: Primary
Password:
	[success=end default=ignore]	pam_unix.so obscure use_authtok try_first_pass yescrypt
Password-Initial:
	[success=end default=ignore]	pam_unix.so obscure yescrypt
`
	pamSystemdProfile = `Name: Register user sessions in the systemd control group hierarchy
Default: yes
Priority: 0
Session-Interactive-Only: yes
Session-Type: Additional
Session:
	optional			pam_systemd.so
`
	pamCapProfile = `Name: Inheritable Capabilities Management
Default: yes
Priority: 0
Auth-Type: Additional
Auth:
	optional			pam_cap.so
`
	pamHead = `#
# /etc/pam.d/common-%s - settings common to all services
#
# As of pam 1.0.1-6, this file is managed by pam-auth-update by default.
# To take advantage of this, it is recommended that you configure any
# local modules either before or after the default block, and use
# pam-auth-update to manage selection of other modules.  See
# pam-auth-update(8) for details.

`
	pamPrimary    = "# here are the per-package modules (the \"Primary\" block)\n"
	pamFallback   = "# here's the fallback if no module succeeds\n"
	pamPrime      = "# prime the stack with a positive return value if there isn't one already;\n# this avoids us returning an error just because nothing sets a success code\n# since the modules above will each just jump around\n"
	pamAdditional = "# and here are more per-package modules (the \"Additional\" block)\n"
	pamEnd        = "# end of pam-auth-update config\n"
)

// pam installe les profils de PAM et les fichiers common-* qu'en tire pam-auth-update.
// trixie : Debian 13, dont libpam-runtime livre ses gabarits (/usr/share/pam) et y ajoute
// pam_umask après pam_permit pour les sessions.
func (b *builder) pam(withCap, trixie bool) {
	b.ship("libpam-runtime", "/usr/share/pam-configs/unix", pamUnixProfile)
	b.ship("libpam-systemd", "/usr/share/pam-configs/systemd", pamSystemdProfile)
	authExtra := ""
	if withCap {
		b.ship("libpam-cap", "/usr/share/pam-configs/capability", pamCapProfile)
		authExtra = "auth\toptional\t\t\tpam_cap.so \n"
	}
	stack := func(t, file, primary, additional string) string {
		umask := ""
		if trixie && t == "session" {
			umask = "# reset the umask for new sessions\nsession optional\t\t\tpam_umask.so\n"
		}
		middle := pamFallback + t + "\trequisite\t\t\tpam_deny.so\n" + pamPrime + t + "\trequired\t\t\tpam_permit.so\n" + umask + pamAdditional
		if trixie {
			v := strings.ReplaceAll(strings.TrimPrefix(file, "common-"), "-noninteractive", "_nonint")
			b.ship("libpam-runtime", "/usr/share/pam/"+file, fmt.Sprintf(pamHead, t)+pamPrimary+"$"+v+"_primary\n"+middle+"$"+v+"_additional\n"+pamEnd)
		}
		return fmt.Sprintf(pamHead, t) + pamPrimary + primary + middle + additional + pamEnd
	}
	b.files["/etc/pam.d/common-auth"] = stack("auth", "common-auth", "auth\t[success=1 default=ignore]\tpam_unix.so nullok\n", authExtra)
	b.files["/etc/pam.d/common-account"] = stack("account", "common-account", "account\t[success=1 new_authtok_reqd=done default=ignore]\tpam_unix.so \n", "")
	b.files["/etc/pam.d/common-password"] = stack("password", "common-password", "password\t[success=1 default=ignore]\tpam_unix.so obscure yescrypt\n", "")
	b.files["/etc/pam.d/common-session"] = stack("session", "common-session", "session\t[default=1]\t\t\tpam_permit.so\n", "session\trequired\tpam_unix.so \nsession\toptional\tpam_systemd.so \n")
	b.files["/etc/pam.d/common-session-noninteractive"] = stack("session", "common-session-noninteractive", "session\t[default=1]\t\t\tpam_permit.so\n", "session\trequired\tpam_unix.so \n")
}

// Unités livrées par les paquets.
const (
	unitSSH       = "[Unit]\nDescription=OpenBSD Secure Shell server\n[Service]\nExecStartPre=/usr/sbin/sshd -t\nExecStart=/usr/sbin/sshd -D $SSHD_OPTS\n[Install]\nWantedBy=multi-user.target\nAlias=sshd.service\n"
	unitTimesync  = "[Unit]\nDescription=Network Time Synchronization\n[Service]\nExecStart=!!/usr/lib/systemd/systemd-timesyncd\n[Install]\nWantedBy=sysinit.target\nAlias=dbus-org.freedesktop.timesync1.service\n"
	unitResolved  = "[Unit]\nDescription=Network Name Resolution\n[Service]\nExecStart=!!/usr/lib/systemd/systemd-resolved\n[Install]\nWantedBy=sysinit.target\nAlias=dbus-org.freedesktop.resolve1.service\n"
	unitRsyslog   = "[Unit]\nDescription=System Logging Service\n[Service]\nExecStart=/usr/sbin/rsyslogd -n -iNONE\n[Install]\nWantedBy=multi-user.target\nAlias=syslog.service\n"
	unitQemuGA    = "[Unit]\nDescription=QEMU Guest Agent\n[Service]\nExecStart=/usr/sbin/qemu-ga\n"
	unitSnapd     = "[Unit]\nDescription=Snap Daemon\n[Service]\nExecStart=/usr/lib/snapd/snapd\n[Install]\nWantedBy=multi-user.target\n"
	unitDocker    = "[Unit]\nDescription=Docker Application Container Engine\n[Service]\nExecStart=/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock\n[Install]\nWantedBy=multi-user.target\n"
	unitContainer = "[Unit]\nDescription=containerd container runtime\n[Service]\nExecStart=/usr/bin/containerd\n[Install]\nWantedBy=multi-user.target\n"
	sshdConfigDeb = "Include /etc/ssh/sshd_config.d/*.conf\nKbdInteractiveAuthentication no\nUsePAM yes\nX11Forwarding yes\nPrintMotd no\nAcceptEnv LANG LC_*\nSubsystem\tsftp\t/usr/lib/openssh/sftp-server\n"
)

// debianLike : ce qu'ont en commun Debian 13 et Ubuntu 24.04.
func (b *builder) debianLike() {
	for pkg, paths := range conffiles {
		for _, p := range paths {
			b.conffile(pkg, p)
		}
	}
	b.unit("openssh-server", "ssh.service", unitSSH, "sshd.service")
	b.unit("systemd-timesyncd", "systemd-timesyncd.service", unitTimesync, "dbus-org.freedesktop.timesync1.service")
	b.files["/etc/ssh/sshd_config"] = sshdConfigDeb
	b.files["/var/lib/ucf/hashfile"] = md5hex(sshdConfigDeb) + "  /etc/ssh/sshd_config\n"
	b.files["/var/lib/ucf/registry"] = "openssh-server\t/etc/ssh/sshd_config\n"
}

// cloudInit : ce qu'écrit cloud-init au premier démarrage chez un hébergeur : la clé donnée
// à l'hébergeur (métadonnées), la connexion par mot de passe fermée, et pour un compte par
// défaut (user), sudo sans mot de passe et root renvoyé vers ce compte.
func (b *builder) cloudInit(user string) {
	b.conffile("cloud-init", "/etc/cloud/cloud.cfg")
	b.conffile("cloud-init", "/etc/profile.d/Z99-cloud-locale-test.sh")
	b.conffile("cloud-init", "/etc/profile.d/Z99-cloudinit-warnings.sh")
	// Ce que cloud-init a appliqué : son compte par défaut (root quand l'image n'en crée pas).
	b.files["/run/cloud-init/combined-cloud-config.json"] = `{"system_info":{"default_user":{"name":"` + cmp.Or(user, "root") + `","lock_passwd":true}}}`
	b.files["/run/cloud-init/instance-data.json"] = `{"_beta_keys":["subplatform"],"v1":{"cloud_name":"hetzner","instance_id":"58212345","local_hostname":"srv","platform":"hetzner","public_ssh_keys":["` + AdminKey + `"],"region":"fsn1"}}`
	b.files["/etc/ssh/sshd_config.d/50-cloud-init.conf"] = "PasswordAuthentication no\n"
	if user == "" {
		b.files["/root/.ssh/authorized_keys"] = AdminKey + "\n"
		return
	}
	b.files["/etc/sudoers.d/90-cloud-init-users"] = "# Created by cloud-init v. 24.4-0ubuntu1~24.04.2 on Tue, 15 Dec 2026 10:00:00 +0000\n\n# User rules for " + user + "\n" + user + " ALL=(ALL) NOPASSWD:ALL\n"
	b.files["/home/"+user+"/.ssh/authorized_keys"] = AdminKey + "\n"
	b.files["/root/.ssh/authorized_keys"] = `no-port-forwarding,no-agent-forwarding,no-X11-forwarding,command="echo 'Please login as the user \"` + user + `\" rather than the user \"root\".';echo;sleep 10;exit 142" ` + AdminKey + "\n"
}

func login(user string) string {
	return "Accepted publickey for " + user + " from 203.0.113.10 port 50122 ssh2: ED25519 " + KeyFingerprint(AdminKey)
}

// Debian13 : installée depuis l'image officielle, un compte debian dans sudo.
func Debian13() *Machine {
	b := newBuilder()
	b.debianLike()
	b.pam(false, true)
	b.accounts(debianSystem, []string{"debian:x:1000:1000:debian,,,:/home/debian:/bin/bash"}, debianGroups("debian"),
		map[string]string{"debian": "$y$j9T$demo$hash"})
	b.files["/home/debian/.ssh/authorized_keys"] = AdminKey + "\n"
	b.listen(sock{tcp4, any4, 22}, sock{tcp6, any6, 22}, sock{udp4, any4, 68})
	b.journal = []string{login("debian")}
	return b.machine()
}

// Debian13Cloud : l'image cloud d'un hébergeur, root seul, sa clé posée par cloud-init.
func Debian13Cloud() *Machine {
	b := newBuilder()
	b.debianLike()
	b.pam(false, true)
	b.cloudInit("")
	b.unit("qemu-guest-agent", "qemu-guest-agent.service", unitQemuGA)
	b.accounts(debianSystem, nil, debianGroups(""), nil)
	b.listen(sock{tcp4, any4, 22}, sock{tcp6, any6, 22}, sock{udp4, "10.0.0.2", 68})
	b.journal = []string{login("root")}
	return b.machine()
}

func ubuntuGroups() []string {
	g := debianGroups("")
	for i, l := range g {
		name, _, _ := strings.Cut(l, ":")
		switch name {
		case "adm", "cdrom", "sudo", "dip", "users":
			g[i] = l + "ubuntu"
		}
	}
	return append(g, "systemd-resolve:x:996:", "syslog:x:102:", "lxd:x:110:ubuntu", "ubuntu:x:1000:")
}

// ubuntu : l'image cloud d'Ubuntu 24.04 chez un hébergeur.
func ubuntu() *builder {
	b := newBuilder()
	b.debianLike()
	b.pam(true, false)
	b.cloudInit("ubuntu")
	b.files["/etc/ssh/sshd_config.d/60-cloudimg-settings.conf"] = "PasswordAuthentication no\n"
	b.unit("systemd-resolved", "systemd-resolved.service", unitResolved, "dbus-org.freedesktop.resolve1.service")
	b.unit("rsyslog", "rsyslog.service", unitRsyslog, "syslog.service")
	b.unit("qemu-guest-agent", "qemu-guest-agent.service", unitQemuGA)
	b.unit("snapd", "snapd.service", unitSnapd)
	b.ship("snapd", "/etc/profile.d/apps-bin-path.sh", "# Expand $PATH to include the directory where snappy applications go.\n")
	b.accounts(ubuntuSystem, []string{"ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash"}, ubuntuGroups(), map[string]string{"ubuntu": "!"})
	b.journal = []string{login("ubuntu")}
	return b
}

var ubuntuPorts = []sock{
	{tcp4, any4, 22},
	{tcp6, any6, 22},
	{tcp4, "127.0.0.53", 53},
	{udp4, "127.0.0.53", 53},
	{tcp4, "127.0.0.54", 53},
	{udp4, "127.0.0.54", 53},
	{udp4, "10.0.0.5", 68},
}

// Ubuntu2404 : l'image cloud d'Ubuntu 24.04, compte ubuntu.
func Ubuntu2404() *Machine {
	b := ubuntu()
	b.listen(ubuntuPorts...)
	return b.machine()
}

// container : un conteneur Docker tel que le moteur le garde dans /var/lib/docker.
func (b *builder) container(id, name, image string, ports map[string]string) {
	dir := "/var/lib/docker/containers/" + id + "/"
	b.files[dir+"config.v2.json"] = `{"ID":"` + id + `","Name":"/` + name + `","Config":{"Image":"` + image + `","Env":["SECRET=ne-doit-jamais-sortir"]},"State":{"Running":true}}`
	pb := make([]string, 0, len(ports))
	for c, host := range ports {
		pb = append(pb, `"`+c+`":[{"HostIp":"","HostPort":"`+host+`"}]`)
	}
	sort.Strings(pb)
	b.files[dir+"hostconfig.json"] = `{"PortBindings":{` + strings.Join(pb, ",") + `}}`
}

// CoolifyKey : la clé que Coolify génère pour piloter son propre serveur.
var CoolifyKey = PubKey(42, "coolify")

// CoolifyHost : Ubuntu 24.04, Docker, Coolify (installé en root par son script), et une base
// PostgreSQL déployée par Coolify avec son port publié.
func CoolifyHost() *Machine {
	b, ports := coolify()
	b.listen(ports...)
	return b.machine()
}

// coolify : Ubuntu 24.04, Docker et Coolify, et ses ports en écoute.
func coolify() (*builder, []sock) {
	b := ubuntu()
	b.unit("docker-ce", "docker.service", unitDocker)
	b.conffile("docker-ce", "/etc/default/docker")
	b.unit("containerd.io", "containerd.service", unitContainer)
	b.conffile("containerd.io", "/etc/containerd/config.toml")
	b.files["/etc/group"] += "docker:x:988:\n"
	b.files["/root/.ssh/authorized_keys"] += CoolifyKey + "\n"
	b.files["/data/coolify/ssh/keys/id.root@host.docker.internal.pub"] = CoolifyKey + "\n"
	b.container("a1", "coolify", "ghcr.io/coollabsio/coolify:4.0.0-beta.380", map[string]string{"8080/tcp": "8000"})
	b.container("a2", "coolify-realtime", "ghcr.io/coollabsio/coolify-realtime:1.0.6", map[string]string{"6001/tcp": "6001", "6002/tcp": "6002"})
	b.container("a3", "coolify-proxy", "traefik:v3.1", map[string]string{"80/tcp": "80", "443/tcp": "443", "443/udp": "443", "8080/tcp": "8080"})
	b.container("a4", "coolify-db", "postgres:15-alpine", nil)
	b.container("a5", "coolify-redis", "redis:7-alpine", nil)
	b.container("b1", "postgresql-x8k2", "postgres:16-alpine", map[string]string{"5432/tcp": "5432"})
	ports := append([]sock{}, ubuntuPorts...)
	for _, p := range []int{80, 443, 8000, 6001, 6002, 8080, 5432} {
		ports = append(ports, sock{tcp4, any4, p}, sock{tcp6, any6, p})
	}
	ports = append(ports, sock{udp4, any4, 443}, sock{udp6, any6, 443})
	return b, ports
}

// Filled : les serveurs déjà remplis, en service depuis longtemps.
func Filled() []Profile {
	return []Profile{{"rempli", "Serveur Coolify en service depuis deux ans (dix applications, retouches à la main)", FilledServer}}
}

// filledApps : les applications du serveur rempli, leur image et le port qu'elles publient.
var filledApps = []struct {
	name, image string
	port        int
}{
	{"blog-k2j4", "ghost:5-alpine", 2368},
	{"boutique-p8x1", "node:22-alpine", 3000},
	{"api-m3n7", "ghcr.io/acme/api:2.4", 8081},
	{"grafana-r5t2", "grafana/grafana:11.3", 3001},
	{"uptime-q9w4", "louislam/uptime-kuma:1", 3002},
	{"n8n-h6j8", "n8nio/n8n:1.70", 5678},
	{"minio-z1x3", "minio/minio:latest", 9000},
	{"plausible-c4v6", "ghcr.io/plausible/community-edition:v2", 8001},
	{"umami-b7n9", "ghcr.io/umami-software/umami:postgresql-latest", 3003},
	{"mattermost-l2k5", "mattermost/mattermost-team-edition:10", 8065},
}

// FilledAddresses : les adresses d'où alice s'est connecté.
var FilledAddresses = []string{"203.0.113.10", "203.0.113.24", "198.51.100.7", "198.51.100.61", "192.0.2.33", "192.0.2.200"}

// DeployKey : la clé de déploiement posée à la main sur root.
var DeployKey = PubKey(23, "deploy@ci")

// sshdPrevious : sshd_config tel que la version précédente d'openssh-server le livrait.
const sshdPrevious = "Include /etc/ssh/sshd_config.d/*.conf\nChallengeResponseAuthentication no\nUsePAM yes\nX11Forwarding yes\nPrintMotd no\nAcceptEnv LANG LC_*\nSubsystem\tsftp\t/usr/lib/openssh/sftp-server\n"

// FilledServer : un serveur Coolify en service depuis deux ans. Dix applications publient leurs
// ports ; alice, l'administrateur, s'y connecte depuis six adresses et a les droits de sudo et de
// Docker ; trois fichiers de paquets ont été retouchés (crontab, logrotate, complétion de bash) ;
// des tâches et des unités de sauvegarde ont été écrites sur place, des groupes laissés par des
// applications ; une clé de déploiement est sur root et un sudoers posé à la main. sshd_config est
// resté à la version précédente de son paquet (mise à jour en --force-confold) : ucf l'a noté.
func FilledServer() *Machine {
	b, ports := coolify()
	for i, a := range filledApps {
		b.container(fmt.Sprintf("c%02d", i), a.name, a.image, map[string]string{strconv.Itoa(a.port) + "/tcp": strconv.Itoa(a.port)})
		ports = append(ports, sock{tcp4, any4, a.port}, sock{tcp6, any6, a.port})
	}
	b.listen(ports...)
	// Retouches à la main de fichiers livrés par un paquet.
	b.files["/etc/crontab"] += "30 4 * * * root /usr/local/bin/purge-logs\n"
	b.files["/etc/cron.daily/logrotate"] += "# rotation forcée le dimanche\n"
	b.files["/etc/profile.d/bash_completion.sh"] += "# complétion de kubectl\n"
	// sshd_config : la mise à jour a gardé l'ancienne version, intacte (historique d'ucf).
	b.files["/etc/ssh/sshd_config"] = sshdPrevious
	b.files["/var/lib/ucf/hashfile.2"] = md5hex(sshdPrevious) + "  /etc/ssh/sshd_config\n"
	// Écrits sur place : sauvegardes, renouvellement de certificats, supervision.
	b.files["/etc/cron.d/sauvegarde-bases"] = "15 3 * * * root /usr/local/bin/sauvegarde-bases >/var/log/sauvegarde.log 2>&1\n"
	b.files["/etc/cron.d/certbot"] = "0 */12 * * * root certbot -q renew\n"
	b.files["/var/spool/cron/crontabs/alice"] = "0 6 * * 1 /home/alice/bin/rapport\n"
	b.files["/etc/systemd/system/sauvegarde.service"] = "[Service]\nType=oneshot\nExecStart=/usr/local/bin/sauvegarde-bases\n"
	b.files["/etc/systemd/system/sauvegarde.timer"] = "[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target\n"
	b.files["/etc/systemd/system/node-exporter.service"] = "[Service]\nExecStart=/usr/local/bin/node_exporter\n[Install]\nWantedBy=multi-user.target\n"
	// alice : administrateur, sudo et Docker ; groupes laissés par des applications.
	b.files["/etc/passwd"] += "alice:x:1001:1001:Alice,,,:/home/alice:/bin/bash\n"
	b.files["/etc/shadow"] += "alice:$y$j9T$demo$hash:20000:0:99999:7:::\n"
	b.files["/etc/group"] = strings.Replace(b.files["/etc/group"], "\nsudo:x:27:ubuntu", "\nsudo:x:27:ubuntu,alice", 1)
	b.files["/etc/group"] = strings.Replace(b.files["/etc/group"], "docker:x:988:", "docker:x:988:alice", 1)
	b.files["/etc/group"] += "alice:x:1001:\ndeploy:x:1002:\nbackup-ops:x:1003:\nmonitoring:x:1004:\n"
	b.files["/home/alice/.ssh/authorized_keys"] = AdminKey + "\n"
	b.files["/etc/sudoers.d/alice"] = "alice ALL=(ALL) NOPASSWD: ALL\n"
	b.files["/root/.ssh/authorized_keys"] += DeployKey + "\n"
	for _, ip := range FilledAddresses {
		b.journal = append(b.journal, "Accepted publickey for alice from "+ip+" port 51022 ssh2: ED25519 "+KeyFingerprint(AdminKey))
	}
	return b.machine()
}

// unitK3s : l'unité qu'écrit le script d'installation de k3s (get.k3s.io).
const unitK3s = `[Unit]
Description=Lightweight Kubernetes
Documentation=https://k3s.io
Wants=network-online.target
After=network-online.target

[Install]
WantedBy=multi-user.target

[Service]
Type=notify
EnvironmentFile=-/etc/default/%N
EnvironmentFile=-/etc/sysconfig/%N
EnvironmentFile=-/etc/systemd/system/k3s.service.env
KillMode=process
Delegate=yes
User=root
# Having non-zero Limit*s causes performance problems due to accounting overhead
# in the kernel. We recommend using cgroups to do container-local accounting.
LimitNOFILE=1048576
LimitNPROC=infinity
LimitCORE=infinity
TasksMax=infinity
TimeoutStartSec=0
Restart=always
RestartSec=5s
ExecStartPre=/bin/sh -xc '! /usr/bin/systemctl is-enabled --quiet nm-cloud-setup.service 2>/dev/null'
ExecStartPre=-/sbin/modprobe br_netfilter
ExecStartPre=-/sbin/modprobe overlay
ExecStart=/usr/local/bin/k3s \
    server \
	'--disable' \
	'traefik' \

`

// K3sNode : Ubuntu 24.04 et k3s installé par son script (serveur).
func K3sNode() *Machine {
	b := ubuntu()
	b.files["/etc/systemd/system/k3s.service"] = unitK3s
	b.files["/etc/systemd/system/k3s.service.env"] = "K3S_TOKEN=secret\n"
	ports := append([]sock{}, ubuntuPorts...)
	ports = append(ports, sock{tcp6, any6, 6443}, sock{tcp6, any6, 10250}, sock{tcp6, any6, 10256},
		sock{tcp4, lo4, 6444}, sock{tcp4, lo4, 10248}, sock{tcp4, lo4, 10249},
		sock{tcp4, lo4, 10257}, sock{tcp4, lo4, 10258}, sock{tcp4, lo4, 10259},
		sock{udp4, any4, 8472})
	b.listen(ports...)
	return b.machine()
}
