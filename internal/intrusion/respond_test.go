package intrusion

import (
	"strings"
	"testing"
	"time"
)

// « Ce n'est pas moi » : toujours trois étapes, la première propre à ce qui a changé.
func TestNotMe(t *testing.T) {
	since := time.Date(2026, 12, 19, 14, 2, 0, 0, time.UTC)
	for _, c := range []struct{ check, key, path, pkg, change, want string }{
		{"cles-ssh", "key:root:SHA256:x", "", "", "added", "Retirez la clé du fichier authorized_keys de root"},
		{"comptes", "user:mallory", "", "", "added", "usermod -L -e 1 mallory"},
		{"comptes", "uid0:toor", "", "", "rule", "usermod -L -e 1 toor"},
		{"comptes", "group:sudo", "", "", "modified", "gpasswd -d <membre> sudo"},
		{"sudoers", "sudoers:/etc/sudoers", "/etc/sudoers", "sudo", "modified", "visudo -f /etc/sudoers"},
		{"cron", "cronexec:/etc/cron.d/x", "", "", "rule", "mv /etc/cron.d/x /root/quarantaine/"},
		{"systemd", "unit:dbus-update.service", "/etc/systemd/system/dbus-update.service", "", "added", "systemctl disable --now dbus-update.service"},
		{"systemd", "unitexec:evil.service", "", "", "rule", "mv /etc/systemd/system/evil.service"},
		{"demarrage", "startup:/etc/pam.d/sshd", "/etc/pam.d/sshd", "openssh-server", "modified", "--force-confmiss openssh-server"},
		{"ports", "tcp:[::]:4444", "", "", "added", "sport = :4444"},
		{"connexions-ssh", "ssh:debian@198.51.100.7", "", "", "added", "ufw deny from 198.51.100.7"},
		{"connexions-ssh", "sshroot:198.51.100.7", "", "", "rule", "usermod -L root"},
		{"demarrage", "startup:/etc/profile", "/etc/profile", "base-files", "removed", "Remettez /etc/profile tel que le livre le paquet base-files"},
	} {
		steps := NotMe(c.check, c.key, c.path, c.pkg, c.change, since)
		if len(steps) != 3 || !strings.Contains(steps[0], c.want) {
			t.Errorf("%s %s : %q", c.check, c.key, steps)
		}
		if !strings.Contains(steps[1], `journalctl --since "2026-12-19 14:02 UTC"`) || !strings.Contains(steps[2], "réinstallez") {
			t.Errorf("%s : étapes 2 et 3 : %q", c.key, steps[1:])
		}
	}
}
