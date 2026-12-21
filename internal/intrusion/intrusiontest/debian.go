// Package intrusiontest fabrique des machines vues par leurs fichiers, pour les tests et la
// démonstration du contrôle d'intrusion : un serveur Debian 12 neuf (installation minimale et
// serveur SSH), tel que le premier passage le lit.
package intrusiontest

import (
	"context"
	"crypto/md5" //nolint:gosec // dpkg note ses fichiers en MD5
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/LightInn/argonis/internal/intrusion"
)

// Machine est une machine en mémoire dont le journal de systemd est lisible (Debian 12 n'a
// plus d'auth.log).
type Machine struct {
	*intrusion.MemReader

	JournalLines []string // messages du journal du serveur SSH
}

// Journal rend les messages au format de « journalctl --output=json ».
func (m *Machine) Journal(_ context.Context, _ intrusion.JournalQuery, _ int64) ([]byte, error) {
	var b strings.Builder
	for _, l := range m.JournalLines {
		fmt.Fprintf(&b, "{\"MESSAGE\":%q}\n", l)
	}
	return []byte(b.String()), nil
}

func md5hex(s string) string {
	m := md5.Sum([]byte(s)) //nolint:gosec // voir l'import
	return hex.EncodeToString(m[:])
}

// PubKey fabrique une ligne authorized_keys ed25519 valide.
func PubKey(seed byte, comment string) string {
	var blob []byte
	put := func(b []byte) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(b))) //nolint:gosec // quelques octets
		blob = append(append(blob, n[:]...), b...)
	}
	put([]byte("ssh-ed25519"))
	put([]byte(strings.Repeat(string([]byte{seed}), 32)))
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + " " + comment
}

// KeyFingerprint rend l'empreinte SHA256 d'une clé fabriquée par PubKey.
func KeyFingerprint(line string) string {
	blob, _ := base64.StdEncoding.DecodeString(strings.Fields(line)[1])
	s := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(s[:])
}

//nolint:gosec // un fichier passwd de démonstration, sans secret
const passwd = `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin
_apt:x:42:65534::/nonexistent:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
systemd-network:x:998:998:systemd Network Management:/:/usr/sbin/nologin
systemd-timesync:x:997:997:systemd Time Synchronization:/:/usr/sbin/nologin
messagebus:x:100:107::/nonexistent:/usr/sbin/nologin
sshd:x:101:65534::/run/sshd:/usr/sbin/nologin
`

const groups = `root:x:0:
daemon:x:1:
bin:x:2:
sys:x:3:
adm:x:4:
tty:x:5:
disk:x:6:
lp:x:7:
mail:x:8:
news:x:9:
uucp:x:10:
man:x:12:
proxy:x:13:
kmem:x:15:
dialout:x:20:
fax:x:21:
voice:x:22:
cdrom:x:24:%[1]s
floppy:x:25:%[1]s
tape:x:26:
sudo:x:27:%[1]s
audio:x:29:%[1]s
dip:x:30:%[1]s
www-data:x:33:
backup:x:34:
operator:x:37:
list:x:38:
irc:x:39:
src:x:40:
shadow:x:42:
utmp:x:43:
video:x:44:%[1]s
sasl:x:45:
plugdev:x:46:%[1]s
staff:x:50:
games:x:60:
users:x:100:%[1]s
nogroup:x:65534:
systemd-journal:x:999:
systemd-network:x:998:
systemd-timesync:x:997:
input:x:101:
sgx:x:102:
kvm:x:103:
render:x:104:
netdev:x:105:%[1]s
_ssh:x:106:
messagebus:x:107:
%[1]s:x:1000:
`

// conffiles : fichiers de configuration livrés par les paquets d'une installation minimale.
var conffiles = map[string][]string{
	"base-files":         {"/etc/profile"},
	"bash-completion":    {"/etc/profile.d/bash_completion.sh"},
	"cron":               {"/etc/cron.d/.placeholder", "/etc/cron.daily/.placeholder", "/etc/cron.hourly/.placeholder", "/etc/cron.monthly/.placeholder", "/etc/cron.weekly/.placeholder", "/etc/pam.d/cron"},
	"cron-daemon-common": {"/etc/crontab"},
	"apt":                {"/etc/cron.daily/apt-compat"},
	"dpkg":               {"/etc/cron.daily/dpkg"},
	"logrotate":          {"/etc/cron.daily/logrotate"},
	"man-db":             {"/etc/cron.daily/man-db", "/etc/cron.weekly/man-db"},
	"e2fsprogs":          {"/etc/cron.d/e2scrub_all"},
	"libc-bin":           {"/etc/ld.so.conf", "/etc/ld.so.conf.d/libc.conf"},
	"libc6":              {"/etc/ld.so.conf.d/x86_64-linux-gnu.conf"},
	"login":              {"/etc/pam.d/login"},
	"passwd":             {"/etc/pam.d/chfn", "/etc/pam.d/chpasswd", "/etc/pam.d/chsh", "/etc/pam.d/newusers", "/etc/pam.d/passwd"},
	"libpam-runtime":     {"/etc/pam.d/other"},
	"libpam-systemd":     {"/etc/pam.d/systemd-user"},
	"openssh-server":     {"/etc/pam.d/sshd"},
	"util-linux":         {"/etc/pam.d/runuser", "/etc/pam.d/runuser-l", "/etc/pam.d/su", "/etc/pam.d/su-l"},
	"sudo":               {"/etc/sudoers", "/etc/sudoers.d/README", "/etc/pam.d/sudo", "/etc/pam.d/sudo-i"},
}

// Fichiers qu'écrit l'installation elle-même : aucun paquet ne les livre tels quels.
var generated = []string{"/etc/pam.d/common-account", "/etc/pam.d/common-auth", "/etc/pam.d/common-password", "/etc/pam.d/common-session", "/etc/pam.d/common-session-noninteractive"}

const (
	sshUnit      = "[Unit]\nDescription=OpenBSD Secure Shell server\n[Service]\nExecStart=/usr/sbin/sshd -D $SSHD_OPTS\n[Install]\nWantedBy=multi-user.target\nAlias=sshd.service\n"
	timesyncUnit = "[Unit]\nDescription=Network Time Synchronization\n[Service]\nExecStart=!!/lib/systemd/systemd-timesyncd\n[Install]\nWantedBy=sysinit.target\nAlias=dbus-org.freedesktop.timesync1.service\n"
	sshdConfig   = "Include /etc/ssh/sshd_config.d/*.conf\nKbdInteractiveAuthentication no\nUsePAM yes\nX11Forwarding yes\nPrintMotd no\nAcceptEnv LANG LC_*\nSubsystem\tsftp\t/usr/lib/openssh/sftp-server\n"
)

// Écoutes d'un serveur neuf : SSH (IPv4 et IPv6) et le client DHCP.
const (
	procTCP  = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0 100 0 0 10 0\n"
	procTCP6 = "  sl  local_address                         remote_address                        st\n   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A\n"
	procUDP  = "  sl  local_address rem_address   st\n  1: 00000000:0044 00000000:0000 07\n"
)

// FreshDebian est un serveur Debian 12 neuf : le compte user (membre de sudo et des groupes
// que l'installateur donne au premier compte), sa clé SSH (seed) et une connexion de sa part
// depuis admin.
func FreshDebian(user string, seed byte, admin string) *Machine {
	key := PubKey(seed, user+"@poste")
	return NewMachine(FreshDebianFiles(user, seed), "Accepted publickey for "+user+" from "+admin+" port 50122 ssh2: ED25519 "+KeyFingerprint(key))
}

// NewMachine sert files et, comme journal du serveur SSH, les lignes journal.
func NewMachine(files map[string]string, journal ...string) *Machine {
	return &Machine{MemReader: intrusion.NewMemReader(files), JournalLines: journal}
}

// FreshDebianFiles : les fichiers de FreshDebian, à modifier avant NewMachine.
func FreshDebianFiles(user string, seed byte) map[string]string {
	key := PubKey(seed, user+"@poste")
	files := map[string]string{
		"/etc/passwd": passwd + user + ":x:1000:1000:" + user + ",,,:/home/" + user + ":/bin/bash\n",
		"/etc/shadow": shadow(user),
		"/etc/group":  fmt.Sprintf(groups, user),
		"/home/" + user + "/.ssh/authorized_keys": key + "\n",
		"/proc/net/tcp":                    procTCP,
		"/proc/net/tcp6":                   procTCP6,
		"/proc/net/udp":                    procUDP,
		"/etc/ssh/sshd_config":             sshdConfig,
		"/etc/systemd/system/sshd.service": sshUnit,
		"/etc/systemd/system/dbus-org.freedesktop.timesync1.service": timesyncUnit,
		"/var/lib/ucf/hashfile":                        md5hex(sshdConfig) + "  /etc/ssh/sshd_config\n",
		"/var/lib/ucf/registry":                        "openssh-server\t/etc/ssh/sshd_config\n",
		"/var/lib/dpkg/info/openssh-server.md5sums":    md5hex(sshUnit) + "  lib/systemd/system/ssh.service\n",
		"/var/lib/dpkg/info/systemd-timesyncd.md5sums": md5hex(timesyncUnit) + "  lib/systemd/system/systemd-timesyncd.service\n",
		"/var/log/journal/4f0c2a/system.journal":       "(journal binaire)",
	}
	pkgs := make([]string, 0, len(conffiles))
	for p := range conffiles {
		pkgs = append(pkgs, p)
	}
	pkgs = append(pkgs, "systemd-timesyncd")
	sort.Strings(pkgs)
	var status strings.Builder
	for _, p := range pkgs {
		fmt.Fprintf(&status, "Package: %s\nStatus: install ok installed\nArchitecture: amd64\n", p)
		if paths := conffiles[p]; len(paths) > 0 {
			status.WriteString("Conffiles:\n")
			for _, path := range paths {
				content := "# " + path + ", livré par " + p + "\n"
				files[path] = content
				fmt.Fprintf(&status, " %s %s\n", path, md5hex(content))
			}
		}
		status.WriteString("\n")
	}
	files["/var/lib/dpkg/status"] = status.String()
	for _, path := range generated {
		files[path] = "# écrit par pam-auth-update\n"
	}
	return files
}

func shadow(user string) string {
	var b strings.Builder
	for _, l := range strings.Split(strings.TrimSpace(passwd), "\n") {
		name, _, _ := strings.Cut(l, ":")
		b.WriteString(name + ":*:19700:0:99999:7:::\n")
	}
	b.WriteString(user + ":$y$j9T$demo$hash:19700:0:99999:7:::\n")
	return b.String()
}
