package intrusion

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
		// Un compte de service garde son service, sudo -u et su : pas d'expiration (-e 1).
		{"comptes", "shell:postgres", "", "", "rule", "passwd -l postgres"},
		{"comptes", "syspw:postgres", "", "", "rule", "passwd -l postgres"},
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
		steps := NotMe(c.check, c.key, c.path, c.pkg, "", c.change, since)
		if strings.HasPrefix(c.key, "shell:") || strings.HasPrefix(c.key, "syspw:") {
			if strings.Contains(steps[0], "-e 1") || strings.Contains(steps[0], "nologin") {
				t.Errorf("%s : le remède casse le service ou su : %q", c.key, steps[0])
			}
		}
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
		{"ports", "tcp:0.0.0.0:4444", "", "", "added", `ss -lntup "sport = :4444"`, `ss -lntup "sport = :4444"`, `ss -lntup "sport = :4444"`},
		{"systemd", "unit:x.service", "/etc/systemd/system/x.service", "", "added", "systemctl cat x.service", "systemctl disable --now x.service", "systemctl disable --now x.service"},
		{"sudoers", "sudoers:/etc/sudoers", "/etc/sudoers", "sudo", "modified", "dpkg --verify sudo", "visudo -f /etc/sudoers", "visudo -f /etc/sudoers"},
		{"demarrage", "startup:/etc/pam.d/sshd", "/etc/pam.d/sshd", "openssh-server", "removed", "dpkg --verify openssh-server", "--force-confmiss openssh-server", ""},
		{"connexions-ssh", "ssh:root@203.0.113.9", "", "", "added", `-g "^Accepted .* for root from 203.0.113.9 port "`, "ufw deny from 203.0.113.9", "ufw deny from 203.0.113.9"},
		{"connexions-ssh", "sshroot:198.51.100.7", "", "", "rule", `journalctl -u ssh -u sshd -u "sshd@*" -g "^Accepted .* for root from 198.51.100.7 port "`, "ufw deny from 198.51.100.7", ""},
		{"connexions-ssh", "ssh:alice@203.0.113.4", "", "", "added", `-g "^Accepted .* for alice from 203.0.113.4 port "`, "ufw deny from 203.0.113.4", ""},
	} {
		if v := Verify(c.check, c.key, c.path, c.pkg); !strings.Contains(v, c.verify) {
			t.Errorf("%s : vérifier = %q", c.key, v)
		}
		if u := Undo(c.check, c.key, c.path, c.pkg, "", c.change); !strings.Contains(u, c.undo) {
			t.Errorf("%s : revenir = %q", c.key, u)
		}
		if h := IfNotMine(c.check, c.key, c.path, ""); c.hint != "" && !strings.Contains(h, c.hint) {
			t.Errorf("%s : si ce n'est pas vous = %q", c.key, h)
		}
	}
	if h := IfNotMine("comptes", "user:root", "", ""); !strings.Contains(h, "passwd -l root") || strings.Contains(h, "usermod") {
		t.Errorf("root ne se verrouille pas en entier : %q", h)
	}
}

// Les remèdes d'une instance se lancent depuis son hôte : chaque commande porte le préfixe, et
// une commande composée passe par sh -c pour s'exécuter en entier dans l'instance.
func TestRemediesOnGuest(t *testing.T) {
	on := On("incus exec web1")
	since := time.Date(2026, 12, 19, 14, 2, 0, 0, time.UTC)
	steps := on.NotMe("comptes", "user:mallory", "", "", "", "added", since)
	if !strings.Contains(steps[0], "(incus exec web1 -- sh -c 'usermod -L -e 1 mallory')") || !strings.Contains(steps[0], "(incus exec web1 -- sh -c 'loginctl terminate-user mallory')") {
		t.Errorf("couper l'accès : %q", steps[0])
	}
	if !strings.Contains(steps[1], `incus exec web1 -- sh -c 'journalctl --since "2026-12-19 14:02 UTC" > /root/traces.log'`) {
		t.Errorf("traces : %q", steps[1])
	}
	if v := on.Verify("systemd", "unit:x.service", "/etc/systemd/system/x.service", ""); v != "incus exec web1 -- sh -c 'systemctl cat x.service && systemctl status x.service'" {
		t.Errorf("vérifier : %q", v)
	}
	if h := on.IfNotMine("ports", "tcp:0.0.0.0:4444", "", ""); !strings.Contains(h, `(incus exec web1 -- sh -c 'ss -lntup "sport = :4444"')`) {
		t.Errorf("port : %q", h)
	}
	if s := NotMe("comptes", "user:mallory", "", "", "", "added", since)[0]; strings.Contains(s, "incus") {
		t.Errorf("sur la machine elle-même, aucun préfixe : %q", s)
	}
}

// Un élément illisible : on le met de côté, et on le décrit sans le lire (ni cat ni systemctl).
func TestRemediesForUnreadable(t *testing.T) {
	steps := NotMe("cron", "illisible:/etc/cron.d/boucle", "/etc/cron.d/boucle", "", "", "rule", time.Now())
	if !strings.Contains(steps[0], "mv /etc/cron.d/boucle /root/quarantaine/") {
		t.Errorf("%q", steps[0])
	}
	if v := Verify("systemd", "illisible:/etc/systemd/system/enorme.timer", "/etc/systemd/system/enorme.timer", ""); v != "ls -l /etc/systemd/system/enorme.timer && stat -L /etc/systemd/system/enorme.timer" {
		t.Errorf("vérifier : %q", v)
	}
}

// Les valeurs viennent de la machine, peut-être compromise : un nom de compte, un chemin ou une
// unité choisis par un intrus ne s'exécutent jamais, ni dans le shell de qui colle la commande
// (sh, bash, zsh ou fish), ni dans l'invité. Une valeur que le shell interpréterait n'entre pas
// dans la commande : son gabarit la remplace, et la commande n'a ni apostrophe (hors
// l'enveloppe sh -c) ni barre oblique inverse. Les commandes sont lancées par sh et par fish
// s'il est là, chaque programme remplacé par un script qui ne fait rien (incus, lui, lance ce
// qui suit « -- », comme dans l'invité).
func TestRemediesNeverRunValues(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("pas de sh")
	}
	shells := [][]string{{sh, "-c"}}
	if fish, err := exec.LookPath("fish"); err == nil {
		shells = append(shells, []string{fish, "--no-config", "-c"})
	}
	dir, bin := t.TempDir(), t.TempDir()
	stub := func(name, body string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!"+sh+"\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Ni last ni lastlog : Debian 13 ne les a plus (wtmp retiré). Une commande qui les appelle
	// échoue ici comme chez l'utilisateur (« command not found »).
	for _, p := range []string{"usermod", "loginctl", "mkdir", "mv", "systemctl", "ssh-keygen", "ufw", "getent", "passwd", "ls", "stat", "journalctl", "gpasswd", "nft"} {
		stub(p, "exit 0")
	}
	stub("incus", `shift 3; exec "$@"`) // incus exec web1 -- <commande>
	stub("sh", `exec `+sh+` "$@"`)
	run := func(name, cmd string) {
		t.Helper()
		if strings.Contains(cmd, `\`) || strings.Count(cmd, "'") > 2 {
			t.Errorf("%s : barre oblique ou apostrophe dans la commande : %q", name, cmd)
		}
		for _, shell := range shells {
			c := exec.CommandContext(t.Context(), shell[0], append(shell[1:], cmd)...)
			c.Dir, c.Env = dir, []string{"PATH=" + bin, "HOME=" + dir}
			out, err := c.CombinedOutput()
			if err != nil && !strings.Contains(cmd, " exact") { // un gabarit se remplace avant de lancer
				t.Errorf("%s : %q ne se lance pas sous %s : %v %s", name, cmd, filepath.Base(shell[0]), err, out)
			}
			if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
				t.Fatalf("%s : une valeur s'est exécutée sous %s : %q", name, filepath.Base(shell[0]), cmd)
			}
		}
	}
	for _, bad := range []string{
		"a$(touch pwned)'b c`touch pwned`;touch pwned",
		"x';touch pwned;#",
		`x\';touch pwned;#`,
		"x b",
	} {
		for _, on := range []On{"", "incus exec web1"} {
			run("vérifier une unité", on.Verify("systemd", "unit:x"+bad+".service", "", ""))
			run("vérifier un compte", on.Verify("comptes", "user:"+bad, "", ""))
			run("vérifier un illisible", on.Verify("cron", "illisible:/etc/cron.d/"+bad, "/etc/cron.d/"+bad, ""))
			run("vérifier une connexion", on.Verify("connexions-ssh", "ssh:"+bad+"@198.51.100.7", "", ""))
			run("verrouiller", on.run("usermod -L -e 1 "+w(bad, phAccount)))
			run("bloquer", on.blockCmd(bad))
			run("quarantaine", on.quarantine("/etc/cron.d/"+bad))
			if got := on.quarantine("/etc/cron.d/" + bad); !strings.Contains(got, "mv <chemin exact> /root") {
				t.Errorf("une valeur à protéger devient son gabarit : %q", got)
			}
			for _, text := range []string{
				on.NotMe("comptes", "user:"+bad, "", "", "", "added", time.Now())[0],
				on.Undo("systemd", "unit:x"+bad+".service", "", "", "", "added"),
				on.IfNotMine("cles-ssh", "key:root:SHA256:x", "/root/.ssh/"+bad, ""),
				on.IfNotMine("comptes", "user:"+bad, "", ""),
				on.NotMe("connexions-ssh", "ssh:"+bad+"@198.51.100.7", "", "", "", "added", time.Now())[0],
			} {
				// La phrase nomme la valeur ; ses commandes, jamais : une fois les mentions de la
				// valeur retirées, rien n'en reste (ni « pwned », ni barre oblique inverse).
				if rest := strings.ReplaceAll(text, bad, ""); strings.Contains(rest, "pwned") || strings.Contains(rest, `\`) {
					t.Errorf("valeur insérée dans une commande : %q", text)
				}
			}
		}
	}
	// Les commandes des remèdes se lancent telles quelles, sous sh comme sous fish.
	for _, cmd := range []string{
		On("").Verify("comptes", "user:postgres", "", ""), On("").blockCmd("198.51.100.7"), On("").blockCmd("2001:db8::7"),
		On("incus exec web1").Verify("comptes", "user:postgres", "", ""), On("incus exec web1").blockCmd("2001:db8::7"),
	} {
		run("commande ordinaire", cmd)
	}
	if got := On("").run("usermod -L -e 1 " + w("bob", phAccount)); got != "usermod -L -e 1 bob" {
		t.Errorf("un nom ordinaire reste tel quel : %q", got)
	}
}

// « Vérifier » un compte lit à part ses connexions SSH et ses sessions ouvertes à la main : sur
// une seule lecture de cinq lignes, les sessions de cron (sysstat, e2scrub… pour root) prenaient
// toute la place. La seconde lecture part même si la première ne trouve rien (journalctl rend 1).
func TestVerifyAccountReadsLoginsAndSessionsApart(t *testing.T) {
	cmd := On("").Verify("comptes", "user:root", "", "")
	if n := strings.Count(cmd, "journalctl "); n != 2 || !strings.Contains(cmd, `" ; journalctl `) {
		t.Fatalf("deux lectures séparées par « ; » attendues : %q", cmd)
	}
	if strings.Contains(cmd, "!") {
		t.Fatalf("« ! » : bash interactif le développerait : %q", cmd)
	}
	re := regexp.MustCompile(sessionsOpened + "root[( ]")
	for line, want := range map[string]bool{
		"pam_unix(su-l:session): session opened for user root(uid=0) by alice(uid=1000)":    true,
		"pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)":    true,
		"pam_unix(login:session): session opened for user root(uid=0) by LOGIN(uid=0)":      true,
		"pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)":            false,
		"pam_unix(sshd:session): session opened for user root(uid=0) by (uid=0)":            false,
		"pam_unix(su-l:session): session opened for user rootkit(uid=0) by alice(uid=1000)": false,
	} {
		if re.MatchString(line) != want {
			t.Errorf("%q : %v, attendu %v", line, !want, want)
		}
	}

	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("pas de sh")
	}
	bin, calls := t.TempDir(), filepath.Join(t.TempDir(), "calls")
	for name, body := range map[string]string{
		"getent": "exit 0", "passwd": "exit 0",
		"journalctl": "echo \"$@\" >> " + calls + "\nexit 1", // rien trouvé
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!"+sh+"\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	c := exec.CommandContext(t.Context(), sh, "-c", cmd)
	c.Env = []string{"PATH=" + bin}
	_ = c.Run()
	b, _ := os.ReadFile(calls)
	if got := strings.Count(string(b), "\n"); got != 2 {
		t.Fatalf("%d lectures du journal, attendu 2 : %s", got, b)
	}
}
