package intrusion

import (
	"os"
	"os/exec"
	"path/filepath"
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

// Chaque signal donne sa commande de vérification et de retour ; chaque ligne à relire, ce
// qu'il faut faire si elle n'est pas de l'utilisateur.
func TestVerifyUndoIfNotMine(t *testing.T) {
	for _, c := range []struct{ check, key, path, pkg, change, verify, undo, hint string }{
		{"cles-ssh", "key:root:SHA256:x", "/root/.ssh/authorized_keys", "", "added", "ssh-keygen -lf /root/.ssh/authorized_keys", "Retirez la clé", "retirez sa ligne de /root/.ssh/authorized_keys"},
		{"comptes", "user:bob", "", "", "added", "getent passwd bob", "usermod -L -e 1 bob", "usermod -L -e 1 bob"},
		{"comptes", "group:sudo", "", "", "modified", "getent group sudo", "gpasswd -d", "gpasswd -d <compte> sudo"},
		{"ports", "tcp:0.0.0.0:4444", "", "", "added", "ss -lntup 'sport = :4444'", "ss -lntup 'sport = :4444'", "ss -lntup 'sport = :4444'"},
		{"systemd", "unit:x.service", "/etc/systemd/system/x.service", "", "added", "systemctl cat x.service", "systemctl disable --now x.service", "systemctl disable --now x.service"},
		{"sudoers", "sudoers:/etc/sudoers", "/etc/sudoers", "sudo", "modified", "dpkg --verify sudo", "visudo -f /etc/sudoers", "visudo -f /etc/sudoers"},
		{"demarrage", "startup:/etc/pam.d/sshd", "/etc/pam.d/sshd", "openssh-server", "removed", "dpkg --verify openssh-server", "--force-confmiss openssh-server", ""},
		{"connexions-ssh", "ssh:root@203.0.113.9", "", "", "added", "-g 'from 203.0.113.9 '", "ufw deny from 203.0.113.9", "ufw deny from 203.0.113.9"},
	} {
		if v := Verify(c.check, c.key, c.path, c.pkg); !strings.Contains(v, c.verify) {
			t.Errorf("%s : vérifier = %q", c.key, v)
		}
		if u := Undo(c.check, c.key, c.path, c.pkg, c.change); !strings.Contains(u, c.undo) {
			t.Errorf("%s : revenir = %q", c.key, u)
		}
		if h := IfNotMine(c.check, c.key, c.path); c.hint != "" && !strings.Contains(h, c.hint) {
			t.Errorf("%s : si ce n'est pas vous = %q", c.key, h)
		}
	}
	if h := IfNotMine("comptes", "user:root", ""); !strings.Contains(h, "passwd -l root") || strings.Contains(h, "usermod") {
		t.Errorf("root ne se verrouille pas en entier : %q", h)
	}
}

// Les remèdes d'une instance se lancent depuis son hôte : chaque commande porte le préfixe, et
// une commande composée passe par sh -c pour s'exécuter en entier dans l'instance.
func TestRemediesOnGuest(t *testing.T) {
	on := On("incus exec web1")
	since := time.Date(2026, 12, 19, 14, 2, 0, 0, time.UTC)
	steps := on.NotMe("comptes", "user:mallory", "", "", "added", since)
	if !strings.Contains(steps[0], "(incus exec web1 -- sh -c 'usermod -L -e 1 mallory')") || !strings.Contains(steps[0], "(incus exec web1 -- sh -c 'loginctl terminate-user mallory')") {
		t.Errorf("couper l'accès : %q", steps[0])
	}
	if !strings.Contains(steps[1], `incus exec web1 -- sh -c 'journalctl --since "2026-12-19 14:02 UTC" > /root/traces.log'`) {
		t.Errorf("traces : %q", steps[1])
	}
	if v := on.Verify("systemd", "unit:x.service", "/etc/systemd/system/x.service", ""); v != "incus exec web1 -- sh -c 'systemctl cat x.service && systemctl status x.service'" {
		t.Errorf("vérifier : %q", v)
	}
	if h := on.IfNotMine("ports", "tcp:0.0.0.0:4444", ""); !strings.Contains(h, `(incus exec web1 -- sh -c 'ss -lntup '\''sport = :4444'\''')`) {
		t.Errorf("port : %q", h)
	}
	if s := NotMe("comptes", "user:mallory", "", "", "added", since)[0]; strings.Contains(s, "incus") {
		t.Errorf("sur la machine elle-même, aucun préfixe : %q", s)
	}
}

// Un élément illisible : on le met de côté, et on le décrit sans le lire (ni cat ni systemctl).
func TestRemediesForUnreadable(t *testing.T) {
	steps := NotMe("cron", "illisible:/etc/cron.d/boucle", "/etc/cron.d/boucle", "", "rule", time.Now())
	if !strings.Contains(steps[0], "mv /etc/cron.d/boucle /root/quarantaine/") {
		t.Errorf("%q", steps[0])
	}
	if v := Verify("systemd", "illisible:/etc/systemd/system/enorme.timer", "/etc/systemd/system/enorme.timer", ""); v != "ls -l /etc/systemd/system/enorme.timer && stat -L /etc/systemd/system/enorme.timer" {
		t.Errorf("vérifier : %q", v)
	}
}

// Les valeurs viennent de la machine, peut-être compromise : un nom de compte, un chemin ou une
// unité choisis par un intrus ne s'exécutent jamais, ni dans le shell de l'hôte qui lance la
// commande d'un invité, ni dans l'invité, ni sur la machine elle-même. Les commandes sont
// lancées par sh, chaque programme remplacé par un script qui ne fait rien (incus, lui, lance
// ce qui suit « -- », comme dans l'invité).
func TestRemediesNeverRunValues(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("pas de sh")
	}
	dir, bin := t.TempDir(), t.TempDir()
	stub := func(name, body string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!"+sh+"\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"usermod", "loginctl", "mkdir", "mv", "systemctl", "ssh-keygen", "ufw", "getent", "passwd", "last", "ls", "stat"} {
		stub(p, "exit 0")
	}
	stub("incus", `shift 3; exec "$@"`) // incus exec web1 -- <commande>
	stub("sh", `exec `+sh+` "$@"`)
	const bad = "a$(touch pwned)'b c`touch pwned`;touch pwned"
	run := func(name, cmd string) {
		t.Helper()
		c := exec.CommandContext(t.Context(), sh, "-c", cmd)
		c.Dir, c.Env = dir, []string{"PATH=" + bin}
		if out, err := c.CombinedOutput(); err != nil {
			t.Errorf("%s : %q ne se lance pas : %v %s", name, cmd, err, out)
		}
		if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
			t.Fatalf("%s : une valeur s'est exécutée : %q", name, cmd)
		}
	}
	for _, on := range []On{"", "incus exec web1"} {
		run("vérifier une unité", on.Verify("systemd", "unit:x"+bad+".service", "", ""))
		run("vérifier un compte", on.Verify("comptes", "user:"+bad, "", ""))
		run("vérifier un illisible", on.Verify("cron", "illisible:/etc/cron.d/"+bad, "/etc/cron.d/"+bad, ""))
		run("verrouiller", on.run("usermod -L -e 1 "+w(bad)))
		run("quarantaine", on.quarantine("/etc/cron.d/"+bad))
		for _, text := range []string{
			on.NotMe("comptes", "user:"+bad, "", "", "added", time.Now())[0],
			on.Undo("systemd", "unit:x"+bad+".service", "", "", "added"),
			on.IfNotMine("cles-ssh", "key:root:SHA256:x", "/root/.ssh/"+bad),
			on.NotMe("connexions-ssh", "ssh:"+bad+"@198.51.100.7", "", "", "added", time.Now())[0],
		} {
			// La phrase peut nommer la valeur ; une commande, jamais sans apostrophes.
			if strings.Contains(text, "-e 1 "+bad) || strings.Contains(text, "terminate-user "+bad) || strings.Contains(text, "usermod -L "+bad) ||
				strings.Contains(text, "--now x"+bad) || strings.Contains(text, "-lf /root/.ssh/"+bad) {
				t.Errorf("valeur insérée telle quelle : %q", text)
			}
		}
	}
}
