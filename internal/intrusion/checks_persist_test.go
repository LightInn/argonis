package intrusion

import (
	"strings"
	"testing"
)

func TestSSHKeysFingerprintAndForcedCommand(t *testing.T) {
	l1, fp1 := pubKey(1, "", "alice@laptop")
	l2, fp2 := pubKey(2, `command="/bin/date",no-pty`, "deploy")
	f := with(healthy(), map[string]string{"/home/alice/.ssh/authorized_keys": "# ma clé\n" + l1 + "\n" + l2 + "\nligne illisible\n"})
	obs := mustRun(t, CheckSSHKeys, f)
	o1, o2 := find(obs, "key:alice:"+fp1), find(obs, "key:alice:"+fp2)
	if o1 == nil || o2 == nil || o1.Kind != KindState {
		t.Fatalf("keys = %v", keys(obs))
	}
	if !strings.Contains(o2.Detail, "commande forcée") || strings.Contains(o1.Detail, "commande forcée") || !strings.Contains(o1.Detail, "alice@laptop") {
		t.Fatalf("détails : %q / %q", o1.Detail, o2.Detail)
	}
	if strings.Contains(o2.Detail, "/bin/date") {
		t.Fatal("le détail ne doit pas recopier la commande")
	}
}

func TestSSHKeysOrderIndependent(t *testing.T) {
	l1, _ := pubKey(1, "", "a")
	l2, _ := pubKey(2, "", "b")
	a := keys(mustRun(t, CheckSSHKeys, with(healthy(), map[string]string{"/root/.ssh/authorized_keys": l1 + "\n" + l2 + "\n"})))
	b := keys(mustRun(t, CheckSSHKeys, with(healthy(), map[string]string{"/root/.ssh/authorized_keys": "# c\n" + l2 + "\n" + l1 + "\n"})))
	if len(a) != 2 || strings.Join(sorted(a), ",") != strings.Join(sorted(b), ",") {
		t.Fatalf("%v / %v", a, b)
	}
}

func sorted(s []string) []string {
	out := append([]string(nil), s...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func TestSSHKeysServiceAccountIsRule(t *testing.T) {
	l, fp := pubKey(3, "", "x")
	f := with(healthy(), map[string]string{"/usr/sbin/.ssh/authorized_keys": l + "\n"})
	o := find(mustRun(t, CheckSSHKeys, f), "key:daemon:"+fp)
	if o == nil || o.Kind != KindRule || o.Severity != SevHigh {
		t.Fatalf("obs = %+v", o)
	}
}

func TestCronSuspiciousPathRule(t *testing.T) {
	f := with(healthy(), map[string]string{
		"/etc/crontab":     "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n",
		"/etc/cron.d/evil": "* * * * * root /tmp/.x/run.sh\n",
		"/etc/cron.d/ok":   "0 3 * * * root /usr/local/bin/backup\n",
	})
	obs := mustRun(t, CheckCron, f)
	if o := find(obs, "cronexec:/etc/cron.d/evil"); o == nil || o.Kind != KindRule || o.Severity != SevHigh {
		t.Fatalf("keys = %v", keys(obs))
	}
	if find(obs, "cronexec:/etc/cron.d/ok") != nil || find(obs, "cronexec:/etc/crontab") != nil {
		t.Fatalf("faux positif : %v", keys(obs))
	}
	if find(obs, "cron:/etc/cron.d/ok") == nil || find(obs, "cron:/etc/crontab") == nil {
		t.Fatalf("états manquants : %v", keys(obs))
	}
}

func TestSuspiciousCommand(t *testing.T) {
	for _, c := range []string{"/tmp/x", "sh -c /var/tmp/a", "/dev/shm/b", "/home/u/.cache/.x/run", "bash /tmp/y", "nohup /tmp/z &", "FOO=1 /tmp/w"} {
		if !suspiciousCommand(c) {
			t.Errorf("%q devrait être suspect", c)
		}
	}
	for _, c := range []string{
		"find /tmp/ -type f -mtime +7 -delete",
		"/srv/app/.venv/bin/gunicorn --bind unix:/tmp/app.sock",
		"/usr/bin/backup --out /var/backups", "run-parts /etc/cron.hourly", "/opt/app/start.sh",
		"echo hello > /tmp/x.log", "/usr/bin/foo --conf=/home/u/.bashrc", "cd /tmp && ./x",
	} {
		if suspiciousCommand(c) {
			t.Errorf("%q ne devrait pas être suspect", c)
		}
	}
}

func TestCronOnlyTheCommandCounts(t *testing.T) {
	f := with(healthy(), map[string]string{
		"/etc/cron.d/clean":              "0 0 * * * root find /tmp/ -type f -mtime +7 -delete\n",
		"/etc/cron.daily/tidy":           "#!/bin/sh\nfind /tmp -mtime +3 -delete\n",
		"/etc/cron.daily/evil":           "#!/bin/sh\n/tmp/.x/run\n",
		"/var/spool/cron/crontabs/alice": "SHELL=/bin/sh\n* * * * * /dev/shm/miner\n",
		"/etc/cron.d/reboot":             "@reboot root /var/tmp/.k/boot\n",
	})
	obs := mustRun(t, CheckCron, f)
	for _, k := range []string{"cronexec:/etc/cron.daily/evil", "cronexec:/var/spool/cron/crontabs/alice", "cronexec:/etc/cron.d/reboot"} {
		if find(obs, k) == nil {
			t.Errorf("règle manquante %s : %v", k, keys(obs))
		}
	}
	for _, k := range []string{"cronexec:/etc/cron.d/clean", "cronexec:/etc/cron.daily/tidy"} {
		if find(obs, k) != nil {
			t.Errorf("faux positif %s", k)
		}
	}
}

func TestSystemdVenvAndSocketAreFine(t *testing.T) {
	f := with(healthy(), map[string]string{"/etc/systemd/system/app.service": "[Service]\nExecStart=/srv/app/.venv/bin/gunicorn --bind unix:/tmp/app.sock\n"})
	if find(mustRun(t, CheckSystemd, f), "unitexec:app.service") != nil {
		t.Fatal("faux positif : l'environnement virtuel et la socket ne sont pas l'exécutable")
	}
}

func TestSystemdExecStartRule(t *testing.T) {
	f := with(healthy(), map[string]string{
		"/etc/systemd/system/evil.service":          "[Service]\nExecStart=/dev/shm/miner\n",
		"/etc/systemd/system/fine.service":          "[Service]\nExecStart=-/usr/bin/fine\n",
		"/etc/systemd/system/fine.service.d/o.conf": "[Service]\nExecStart=/tmp/x\n",
	})
	obs := mustRun(t, CheckSystemd, f)
	if o := find(obs, "unitexec:evil.service"); o == nil || o.Kind != KindRule {
		t.Fatalf("keys = %v", keys(obs))
	}
	if find(obs, "unitexec:fine.service") != nil || find(obs, "unit:fine.service") == nil {
		t.Fatalf("keys = %v", keys(obs))
	}
}

func TestStartupFilesIgnoreMissing(t *testing.T) {
	f := with(healthy(), map[string]string{"/etc/ssh/sshd_config": "PermitRootLogin no\n", "/etc/pam.d/sshd": "auth required pam_unix.so\n", "/etc/rc.local": "#!/bin/sh\n"})
	obs := mustRun(t, CheckStartup, f)
	for _, k := range []string{"startup:/etc/ssh/sshd_config", "startup:/etc/pam.d/sshd", "startup:/etc/rc.local"} {
		if find(obs, k) == nil {
			t.Errorf("%s manquant : %v", k, keys(obs))
		}
	}
	if o := mustRun(t, CheckStartup, healthy()); len(o) != 0 {
		t.Fatalf("rien à observer : %v", keys(o))
	}
}

func TestStage1NeverListsRoot(t *testing.T) {
	l, _ := pubKey(1, "", "a")
	f := with(healthy(), map[string]string{
		"/etc/sudoers": "x", "/etc/sudoers.d/a": "x", "/etc/cron.d/a": "x", "/etc/systemd/system/a.service": "[Service]\n",
		"/etc/pam.d/a": "x", "/home/alice/.ssh/authorized_keys": l, "/home/bob/file": "x", "/usr/lib/x": "x",
	})
	allowed := map[string]bool{
		"/etc/sudoers.d": true, "/etc/cron.d": true, "/etc/cron.hourly": true, "/etc/cron.daily": true,
		"/etc/cron.weekly": true, "/etc/cron.monthly": true, "/var/spool/cron/crontabs": true, "/etc/systemd/system": true,
		"/etc/profile.d": true, "/etc/ld.so.conf.d": true, "/etc/pam.d": true, "/etc/ssh/sshd_config.d": true,
		// Provenances : profils de PAM, clés de Coolify, conteneurs de Docker (un niveau chacun).
		"/usr/share/pam-configs": true, "/data/coolify/ssh/keys": true, "/var/lib/docker/containers": true,
	}
	r := NewMemReader(f)
	e := NewEnv(r, nil, nil)
	for _, c := range Stage1() {
		if _, err := c.Run(nil2ctx(), e); err != nil && !isUnreadable(err) {
			_ = err // un contrôle réseau peut manquer de /proc : seul le listage nous intéresse ici
		}
	}
	for _, d := range r.Lists {
		if !allowed[d] {
			t.Fatalf("dossier listé hors liste fermée : %q", d)
		}
	}
}

// Une clé sur root donne la machine entière : critique, et son ajout part en priorité la plus haute.
func TestSSHKeysRootIsCritical(t *testing.T) {
	lr, fpr := pubKey(3, "", "x@kali")
	la, fpa := pubKey(4, "", "alice@laptop")
	f := with(healthy(), map[string]string{"/root/.ssh/authorized_keys": lr + "\n", "/home/alice/.ssh/authorized_keys": la + "\n"})
	obs := mustRun(t, CheckSSHKeys, f)
	if o := find(obs, "key:root:"+fpr); o == nil || o.Severity != SevCritical {
		t.Fatalf("clé root : %+v", o)
	}
	if o := find(obs, "key:alice:"+fpa); o == nil || o.Severity != SevHigh {
		t.Fatalf("clé d'un compte ordinaire : %+v", o)
	}
	if !TakesOver(checkSSHKeys, "key:root:"+fpr) || TakesOver(checkSSHKeys, "key:alice:"+fpa) || !TakesOver(checkAccounts, "user:bob") || TakesOver(checkAccounts, "group:bob") {
		t.Fatal("TakesOver : une clé sur root ou un nouveau compte, rien d'autre")
	}
}
