package intrusion

import (
	"fmt"
	"strings"
	"testing"
)

func TestAccountsHealthyHasNoRule(t *testing.T) {
	for _, o := range mustRun(t, CheckAccounts, healthy()) {
		if o.Kind == KindRule {
			t.Fatalf("règle inattendue sur une machine saine : %+v", o)
		}
	}
}

func TestAccountsUID0Rule(t *testing.T) {
	f := with(healthy(), map[string]string{"/etc/passwd": healthy()["/etc/passwd"] + "toor:x:0:0::/root:/bin/sh\n", "/etc/shadow": healthy()["/etc/shadow"] + "toor:!:1:::::\n"})
	o := find(mustRun(t, CheckAccounts, f), "uid0:toor")
	if o == nil || o.Kind != KindRule || o.Severity != SevCritical {
		t.Fatalf("obs = %+v", o)
	}
}

func TestAccountsServiceShellRule(t *testing.T) {
	f := with(healthy(), map[string]string{
		"/etc/passwd":                 healthy()["/etc/passwd"] + "backdoor:x:998:998::/var/x:/bin/bash\n",
		"/etc/shadow":                 healthy()["/etc/shadow"] + "backdoor:!:1:::::\n",
		"/var/x/.ssh/authorized_keys": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl dev\n",
	})
	obs := mustRun(t, CheckAccounts, f)
	if o := find(obs, "shell:backdoor"); o == nil || o.Severity != SevHigh || o.Kind != KindRule ||
		o.Detail != "Shell : /bin/bash ; joignable par : 1 clé SSH dans /var/x/.ssh/authorized_keys" {
		t.Fatalf("obs = %+v", o)
	}
	if find(obs, "shell:daemon") != nil {
		t.Fatal("daemon a nologin : pas de règle")
	}
}

// Le compte postgres de Debian 13 : bash, mot de passe verrouillé, aucune clé. Personne ne s'y
// connecte : pas de règle, l'élément est attendu avec sa raison. La règle naît dès qu'une porte
// s'ouvre, et dit laquelle : un mot de passe, une clé (dans le dossier, ou dans le fichier que
// nomme AuthorizedKeysFile), des clés que donne AuthorizedKeysCommand, un fichier de clés
// illisible.
func TestServiceShellNeedsAWayIn(t *testing.T) {
	base := with(healthy(), map[string]string{
		"/etc/passwd": healthy()["/etc/passwd"] + "postgres:x:110:110:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash\n",
		"/etc/shadow": healthy()["/etc/shadow"] + "postgres:!:1:::::\n",
	})
	obs := mustRun(t, CheckAccounts, base)
	if o := find(obs, "shell:postgres"); o != nil {
		t.Fatalf("verrouillé et sans clé : pas de règle, %+v", o)
	}
	u := find(obs, "user:postgres")
	if u == nil || !u.Expected || !u.Inert || u.Settles != "shell:postgres" ||
		u.Reason != "compte du paquet postgresql (shell /bin/bash) : mot de passe verrouillé, aucune clé SSH" {
		t.Fatalf("user:postgres = %+v", u)
	}
	for name, c := range map[string]struct {
		files map[string]string
		by    string
	}{
		"mot de passe posé": {map[string]string{"/etc/shadow": healthy()["/etc/shadow"] + "postgres:$y$j9T$abc:1:::::\n"}, "mot de passe défini"},
		"clé ajoutée":       {map[string]string{"/var/lib/postgresql/.ssh/authorized_keys": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl dev\n"}, "1 clé SSH dans /var/lib/postgresql/.ssh/authorized_keys"},
		"AuthorizedKeysFile": {map[string]string{
			"/etc/ssh/sshd_config.d/cles.conf": "AuthorizedKeysFile /etc/ssh/cles/%u\n",
			"/etc/ssh/cles/postgres":           "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl dev\n# commentaire\n",
		}, "1 clé SSH dans /etc/ssh/cles/postgres"},
		"AuthorizedKeysCommand":   {map[string]string{"/etc/ssh/sshd_config": "AuthorizedKeysCommand /usr/local/bin/cles %u\n"}, "AuthorizedKeysCommand (/usr/local/bin/cles %u) peut lui donner des clés"},
		"TrustedUserCAKeys":       {map[string]string{"/etc/ssh/sshd_config": "TrustedUserCAKeys /etc/ssh/ca.pub\n"}, "TrustedUserCAKeys (/etc/ssh/ca.pub) : un certificat à son nom l'ouvre"},
		"HostbasedAuthentication": {map[string]string{"/etc/ssh/sshd_config.d/hotes.conf": "HostbasedAuthentication yes\n"}, "HostbasedAuthentication yes : un hôte de confiance peut l'ouvrir"},
		"Include hors de sshd_config.d": {map[string]string{
			"/etc/ssh/sshd_config":       "Include autres/*.conf\nPasswordAuthentication no\n",
			"/etc/ssh/autres/cles.conf":  "AuthorizedKeysCommand /usr/local/bin/cles %u\n",
			"/etc/ssh/autres/ignore.txt": "TrustedUserCAKeys /etc/ssh/ca.pub\n",
		}, "AuthorizedKeysCommand (/usr/local/bin/cles %u) peut lui donner des clés"},
	} {
		obs := mustRun(t, CheckAccounts, with(base, c.files))
		o := find(obs, "shell:postgres")
		if o == nil || o.Severity != SevMedium || o.Detail != "Shell : /bin/bash ; joignable par : "+c.by {
			t.Errorf("%s : %+v", name, o)
		}
		if u := find(obs, "user:postgres"); u == nil || u.Expected || u.Settles != "" {
			t.Errorf("%s : joignable, le compte n'est plus attendu : %+v", name, u)
		}
	}
}

// Un compte sans dossier (/nonexistent) reste joignable par un fichier de clés au chemin absolu :
// sshd le lit sans le dossier. Un intrus root qui crée un tel compte avec sa clé est signalé.
func TestServiceShellHomelessAbsoluteKeyFile(t *testing.T) {
	f := with(healthy(), map[string]string{
		"/etc/passwd":                      healthy()["/etc/passwd"] + "svc:x:990:990::/nonexistent:/bin/bash\n",
		"/etc/shadow":                      healthy()["/etc/shadow"] + "svc:!:1:::::\n",
		"/etc/ssh/sshd_config.d/cles.conf": "AuthorizedKeysFile .ssh/authorized_keys %h/.ssh/autres /etc/ssh/cles/%u\n",
		"/etc/ssh/cles/svc":                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl dev\n",
	})
	obs := mustRun(t, CheckAccounts, f)
	if o := find(obs, "shell:svc"); o == nil || o.Detail != "Shell : /bin/bash ; joignable par : 1 clé SSH dans /etc/ssh/cles/svc" {
		t.Fatalf("shell:svc = %+v", o)
	}
	if u := find(obs, "user:svc"); u == nil || u.Expected {
		t.Fatalf("user:svc = %+v", u)
	}
	delete(f, "/etc/ssh/cles/svc")
	if o := find(mustRun(t, CheckAccounts, f), "shell:svc"); o != nil {
		t.Fatalf("sans clé : pas de règle, %+v", o)
	}
}

func TestAccountsEmptyPasswordRule(t *testing.T) {
	f := with(healthy(), map[string]string{"/etc/shadow": "root:!:1:::::\ndaemon:*:1:::::\nalice::1:::::\n"})
	if o := find(mustRun(t, CheckAccounts, f), "emptypw:alice"); o == nil || o.Severity != SevCritical {
		t.Fatalf("obs = %+v", o)
	}
}

func TestAccountsServicePasswordRule(t *testing.T) {
	f := with(healthy(), map[string]string{"/etc/shadow": "root:!:1:::::\ndaemon:$y$j9T$abc:1:::::\nalice:!:1:::::\n"})
	if o := find(mustRun(t, CheckAccounts, f), "syspw:daemon"); o == nil || o.Severity != SevHigh {
		t.Fatalf("obs = %+v", o)
	}
}

func TestAccountsNeverLeakHash(t *testing.T) {
	for _, o := range mustRun(t, CheckAccounts, healthy()) {
		if s := fmt.Sprintf("%+v", o); strings.Contains(s, "SECRETHASH") || strings.Contains(s, "xyzxyz") {
			t.Fatalf("fuite d'un hachage : %s", s)
		}
	}
}

func TestAccountsStateKeys(t *testing.T) {
	obs := mustRun(t, CheckAccounts, healthy())
	if o := find(obs, "user:alice"); o == nil || o.Kind != KindState || o.Fingerprint != "1000:1000:/home/alice:/bin/bash" {
		t.Fatalf("user:alice = %+v", o)
	}
	if o := find(obs, "group:sudo"); o == nil || o.Fingerprint != "27:alice" {
		t.Fatalf("group:sudo = %+v", o)
	}
}

func TestAccountsPasswdMissingIsUnreadable(t *testing.T) {
	_, _, err := runCheck(t, CheckAccounts, map[string]string{})
	if !isUnreadable(err) {
		t.Fatalf("err = %v, attendu ErrUnreadable", err)
	}
}

func TestPreloadRule(t *testing.T) {
	if len(mustRun(t, CheckPreload, healthy())) != 0 {
		t.Fatal("pas de fichier : rien")
	}
	if len(mustRun(t, CheckPreload, with(healthy(), map[string]string{"/etc/ld.so.preload": "# rien\n\n"}))) != 0 {
		t.Fatal("fichier sans ligne utile : rien")
	}
	o := find(mustRun(t, CheckPreload, with(healthy(), map[string]string{"/etc/ld.so.preload": "/lib/libevil.so\n"})), "preload")
	if o == nil || o.Severity != SevCritical || o.Kind != KindRule {
		t.Fatalf("obs = %+v", o)
	}
}

func TestSudoersFingerprints(t *testing.T) {
	f := with(healthy(), map[string]string{"/etc/sudoers": "root ALL=(ALL) ALL\n", "/etc/sudoers.d/90-x": "alice ALL=(ALL) NOPASSWD:ALL\n"})
	obs := mustRun(t, CheckSudoers, f)
	if find(obs, "sudoers:/etc/sudoers") == nil || find(obs, "sudoers:/etc/sudoers.d/90-x") == nil {
		t.Fatalf("keys = %v", keys(obs))
	}
	if mustRun(t, CheckSudoers, healthy()) != nil {
		t.Fatal("sans sudo : aucune observation, aucune erreur")
	}
}

// Des comptes système qui ouvrent une session ou reçoivent des clés par conception (PostgreSQL
// de Debian, git de Gitea/GitLab) ne doivent pas déclencher une alerte haute chaque jour.
func TestKnownServiceLoginsAreMediumNotHigh(t *testing.T) {
	f := with(healthy(), map[string]string{
		"/etc/passwd":                    healthy()["/etc/passwd"] + "postgres:x:110:110::/var/lib/postgresql:/bin/bash\ngit:x:111:111::/home/git:/bin/bash\n",
		"/etc/shadow":                    healthy()["/etc/shadow"] + "postgres:*:1:::::\ngit:*:1:::::\n",
		"/home/git/.ssh/authorized_keys": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl dev\n",
	})
	obs := mustRun(t, CheckAccounts, f)
	if o := find(obs, "shell:postgres"); o != nil {
		t.Fatalf("postgres verrouillé et sans clé : pas de règle, %+v", o)
	}
	if o := find(obs, "shell:git"); o == nil || o.Severity != SevMedium {
		t.Fatalf("git : %+v", o)
	}
	n := 0
	for _, o := range mustRun(t, CheckSSHKeys, f) {
		if strings.HasPrefix(o.Key, "key:git:") {
			n++
			if o.Kind != KindRule || o.Severity != SevMedium {
				t.Fatalf("clé du compte git : %+v", o)
			}
		}
	}
	if n != 1 {
		t.Fatalf("la clé du compte git doit être vue (moyenne) : %d", n)
	}
	// un compte inconnu joignable reste une alerte haute
	g := with(healthy(), map[string]string{"/etc/passwd": healthy()["/etc/passwd"] + "backdoor:x:998:998::/var/x:/bin/bash\n", "/etc/shadow": healthy()["/etc/shadow"] + "backdoor:$y$j9T$abc:1:::::\n"})
	if o := find(mustRun(t, CheckAccounts, g), "shell:backdoor"); o == nil || o.Severity != SevHigh {
		t.Fatalf("backdoor : %+v", o)
	}
}
