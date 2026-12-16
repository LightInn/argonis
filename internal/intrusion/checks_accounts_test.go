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
	f := with(healthy(), map[string]string{"/etc/passwd": healthy()["/etc/passwd"] + "backdoor:x:998:998::/var/x:/bin/bash\n", "/etc/shadow": healthy()["/etc/shadow"] + "backdoor:!:1:::::\n"})
	obs := mustRun(t, CheckAccounts, f)
	if o := find(obs, "shell:backdoor"); o == nil || o.Severity != SevHigh || o.Kind != KindRule {
		t.Fatalf("obs = %+v", o)
	}
	if find(obs, "shell:daemon") != nil {
		t.Fatal("daemon a nologin : pas de règle")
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
	_, err, _ := runCheck(t, CheckAccounts, map[string]string{})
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
