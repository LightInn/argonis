package intrusiontest

import "strings"

// Serveurs d'hébergeur réels : /etc/passwd, /etc/shadow (champ mot de passe seul : « * », « ! »
// ou « !* », aucun hachage) et /etc/group relevés sur les images debian:12 et debian:13 après
// l'installation des paquets courants d'un serveur loué (openssh-server, cloud-init,
// exim4-daemon-light, postgresql, docker.io, unattended-upgrades, sudo, cron) et d'un compte
// debian dans sudo et adm. Les comptes système y ont chacun leur forme (nologin, false, sync ;
// « * », « ! », « !* » ; uid sous 1000 ou entre 990 et 999 sur Debian 13) : tous doivent être
// reconnus d'origine.

// HostingProfiles : les deux serveurs d'hébergeur réels.
func HostingProfiles() []Profile {
	return []Profile{
		{"debian12-hebergeur", "Debian 12 chez un hébergeur (comptes réels : exim4, PostgreSQL, Docker, cloud-init)", Debian12Hosting},
		{"debian13-hebergeur", "Debian 13 chez un hébergeur (comptes réels : exim4, PostgreSQL, Docker, cloud-init)", Debian13Hosting},
	}
}

// Relevés de debian:12.
//
//nolint:gosec // comptes de démonstration, sans aucun hachage
const (
	passwdDebian12Hosting = `root:x:0:0:root:/root:/bin/bash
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
Debian-exim:x:100:102::/var/spool/exim4:/usr/sbin/nologin
messagebus:x:101:103::/nonexistent:/usr/sbin/nologin
postgres:x:102:107:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash
sshd:x:103:65534::/run/sshd:/usr/sbin/nologin
debian:x:1000:1000::/home/debian:/bin/bash
`
	shadowDebian12Hosting = `root:*
daemon:*
bin:*
sys:*
sync:*
games:*
man:*
lp:*
mail:*
news:*
uucp:*
proxy:*
www-data:*
backup:*
list:*
irc:*
_apt:*
nobody:*
systemd-network:!*
systemd-timesync:!*
Debian-exim:!
messagebus:!
postgres:!
sshd:!
debian:!
`
	groupDebian12Hosting = `root:x:0:
daemon:x:1:
bin:x:2:
sys:x:3:
adm:x:4:debian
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
cdrom:x:24:
floppy:x:25:
tape:x:26:
sudo:x:27:debian
audio:x:29:
dip:x:30:
www-data:x:33:
backup:x:34:
operator:x:37:
list:x:38:
irc:x:39:
src:x:40:
shadow:x:42:
utmp:x:43:
video:x:44:
sasl:x:45:
plugdev:x:46:
staff:x:50:
games:x:60:
users:x:100:
nogroup:x:65534:
crontab:x:101:
systemd-journal:x:999:
systemd-network:x:998:
systemd-timesync:x:997:
Debian-exim:x:102:
messagebus:x:103:
ssl-cert:x:104:postgres
_ssh:x:105:
docker:x:106:
postgres:x:107:
debian:x:1000:
`
)

// Relevés de debian:13.
//
//nolint:gosec // comptes de démonstration, sans aucun hachage
const (
	passwdDebian13Hosting = `root:x:0:0:root:/root:/bin/bash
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
systemd-timesync:x:996:996:systemd Time Synchronization:/:/usr/sbin/nologin
dhcpcd:x:100:65534:DHCP Client Daemon:/usr/lib/dhcpcd:/bin/false
Debian-exim:x:101:101::/var/spool/exim4:/usr/sbin/nologin
messagebus:x:995:995:System Message Bus:/nonexistent:/usr/sbin/nologin
sshd:x:994:65534:sshd user:/run/sshd:/usr/sbin/nologin
postgres:x:102:105:PostgreSQL administrator:/var/lib/postgresql:/bin/bash
debian:x:1000:1000::/home/debian:/bin/bash
`
	shadowDebian13Hosting = `root:*
daemon:*
bin:*
sys:*
sync:*
games:*
man:*
lp:*
mail:*
news:*
uucp:*
proxy:*
www-data:*
backup:*
list:*
irc:*
_apt:*
nobody:*
systemd-network:!*
systemd-timesync:!*
dhcpcd:!
Debian-exim:!
messagebus:!*
sshd:!*
postgres:!
debian:!
`
	groupDebian13Hosting = `root:x:0:
daemon:x:1:
bin:x:2:
sys:x:3:
adm:x:4:debian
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
cdrom:x:24:
floppy:x:25:
tape:x:26:
sudo:x:27:debian
audio:x:29:
dip:x:30:
www-data:x:33:
backup:x:34:
operator:x:37:
list:x:38:
irc:x:39:
src:x:40:
shadow:x:42:
utmp:x:43:
video:x:44:
sasl:x:45:
plugdev:x:46:
staff:x:50:
games:x:60:
users:x:100:
nogroup:x:65534:
systemd-journal:x:999:
systemd-network:x:998:
crontab:x:997:
systemd-timesync:x:996:
Debian-exim:x:101:
messagebus:x:995:
ssl-cert:x:102:postgres
_ssh:x:103:
docker:x:104:
postgres:x:105:
debian:x:1000:
`
)

// hosting : un serveur d'hébergeur Debian : comptes et groupes réels, cloud-init avec le compte
// debian, exim4 et PostgreSQL sur la boucle locale, SSH ouvert, Docker installé.
func hosting(passwd, shadow, group string, trixie bool) *Machine {
	b := newBuilder()
	b.debianLike()
	b.pam(false, trixie)
	b.cloudInit("debian")
	b.ship("exim4-base", "/etc/cron.daily/exim4-base", "#!/bin/sh\n# exim4-base : purge des files d'attente\n")
	b.unit("docker.io", "docker.service", unitDocker)
	b.unit("containerd", "containerd.service", unitContainer)
	b.files["/etc/passwd"] = passwd
	var sh strings.Builder
	for _, l := range strings.Split(strings.TrimSpace(shadow), "\n") {
		sh.WriteString(l + ":20000:0:99999:7:::\n")
	}
	b.files["/etc/shadow"] = sh.String()
	b.files["/etc/group"] = group
	b.listen(sock{tcp4, any4, 22}, sock{tcp6, any6, 22}, sock{tcp4, lo4, 25}, sock{tcp6, "::1", 25},
		sock{tcp4, lo4, 5432}, sock{tcp6, "::1", 5432}, sock{udp4, "10.0.0.2", 68})
	b.journal = []string{login("debian")}
	return b.machine()
}

// Debian12Hosting : Debian 12 chez un hébergeur, comptes réels.
func Debian12Hosting() *Machine {
	return hosting(passwdDebian12Hosting, shadowDebian12Hosting, groupDebian12Hosting, false)
}

// Debian13Hosting : Debian 13 chez un hébergeur, comptes réels.
func Debian13Hosting() *Machine {
	return hosting(passwdDebian13Hosting, shadowDebian13Hosting, groupDebian13Hosting, true)
}
