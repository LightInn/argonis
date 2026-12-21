package intrusion

import "testing"

// Chaque famille a son lot ; ce qui donne un accès et n'est pas d'origine reste seul, même
// modifié depuis son paquet ou écrit sur place dans un dossier qui a son lot.
func TestLotOf(t *testing.T) {
	written := writtenHere("/etc/cron.d/backup")
	for _, c := range []struct {
		check, key, path, reason string
		expected                 bool
		id, part                 string
	}{
		{checkAccounts, "user:daemon", "", "compte système", true, LotOrigin, ""},
		{checkSSHKeys, "key:root:SHA256:x", "/root/.ssh/authorized_keys", "clé ajoutée sur place", false, "seul:cles-ssh:key:root:SHA256:x", ""},
		{"sudoers", "sudoers:/etc/sudoers.d/ops", "/etc/sudoers.d/ops", writtenHere("/etc/sudoers.d/ops"), false, "seul:sudoers:sudoers:/etc/sudoers.d/ops", ""},
		{"demarrage", "startup:/etc/pam.d/sshd", "/etc/pam.d/sshd", "fichier du paquet openssh-server" + reasonModified, false, "seul:demarrage:startup:/etc/pam.d/sshd", ""},
		{"demarrage", "startup:/etc/ssh/sshd_config", "/etc/ssh/sshd_config", "fichier du paquet openssh-server" + reasonModified, false, "seul:demarrage:startup:/etc/ssh/sshd_config", ""},
		{checkAccounts, "user:alice", "", "compte de connexion : shell /bin/bash", false, "seul:comptes:user:alice", ""},
		{checkAccounts, "group:docker", "", "droits d'administration, alice est membre", false, "seul:comptes:group:docker", ""},
		{checkAccounts, "group:app", "", reasonEmptyGroup + " (GID 1002) sans membre, qui n'est le groupe personnel d'aucun compte", false, lotEmptyGroups, "app"},
		{checkSSHLogins, "ssh:alice@203.0.113.7", "", "connexion réussie", false, "ssh:alice", "203.0.113.7"},
		{checkPorts, "tcp:0.0.0.0:3000", "", "ouvert à tout le réseau, " + reasonDocker + "app (node:22) : vérifiez", false, lotDocker, "app"},
		{checkPorts, "tcp:0.0.0.0:4444", "", "ouvert à tout le réseau : vérifiez que vous l'attendez", false, "seul:ports:tcp:4444", ""},
		{checkPorts, "tcp6:[::]:4444", "", "ouvert à tout le réseau : vérifiez que vous l'attendez", false, "seul:ports:tcp:4444", ""},
		{"cron", "cron:/etc/cron.daily/logrotate", "/etc/cron.daily/logrotate", "fichier du paquet logrotate" + reasonModified, false, lotModified, "/etc/cron.daily/logrotate"},
		{"cron", "cron:/etc/cron.d/backup", "/etc/cron.d/backup", written, false, "ecrits:/etc/cron.d", "backup"},
		{checkSystemd, "unit:app.service", "/etc/systemd/system/app.service", writtenHere("/etc/systemd/system/app.service"), false, "ecrits:/etc/systemd/system", "app.service"},
		{"demarrage", "startup:/etc/rc.local", "/etc/rc.local", reasonUnknown + "aucune base de paquets lisible", false, "inconnus:/etc", "rc.local"},
	} {
		id, part := LotOf(c.check, c.key, c.path, c.reason, c.expected)
		if id != c.id || part != c.part {
			t.Errorf("%s : lot %q (%q), voulu %q (%q)", c.key, id, part, c.id, c.part)
		}
	}
}

func TestLotLabel(t *testing.T) {
	for _, c := range []struct {
		id                     string
		members                []LotMember
		title, contains, start string
	}{
		{lotDocker, []LotMember{{Part: "web"}, {Part: "web"}, {Part: "api"}}, "3 ports publiés par Docker, de 2 conteneurs", "api, web", "docker ps"},
		{lotDocker, []LotMember{{Part: "web"}}, "1 port publié par Docker, d'un conteneur", "web", "docker ps"},
		{"ssh:alice", []LotMember{{Part: "203.0.113.7"}, {Part: "198.51.100.2"}}, "Connexions SSH de alice depuis 2 adresses", "198.51.100.2, 203.0.113.7", "journalctl -u ssh -u sshd -g 'for alice from'"},
		{lotModified, []LotMember{{"/etc/default/grub", "grub2-common"}, {"/etc/cron.daily/logrotate", "logrotate"}}, "2 fichiers de paquets modifiés depuis l'installation", "/etc/cron.daily/logrotate, /etc/default/grub", "dpkg --verify grub2-common logrotate"},
		{"ecrits:/etc/cron.d", []LotMember{{Part: "backup"}}, "1 fichier écrit sur place dans /etc/cron.d", "backup", "ls -la /etc/cron.d"},
		{lotEmptyGroups, []LotMember{{Part: "b"}, {Part: "a"}}, "2 groupes sans membre ni droit", "a, b", "getent group a b"},
	} {
		title, contains, cmd := LotLabel(c.id, c.members)
		if title != c.title || contains != c.contains || cmd != c.start && cmd[:len(c.start)] != c.start {
			t.Errorf("%s : %q / %q / %q", c.id, title, contains, cmd)
		}
	}
}
