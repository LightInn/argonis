package intrusion

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// forgedSSH : ce que n'importe qui peut faire écrire à sshd sans se connecter (un nom
// d'utilisateur refusé est recopié tel quel, espaces compris), et ce qu'écrivent sudo et su
// quand alice devient root. Rien de cela n'est une connexion de root.
var forgedSSH = []string{
	"Invalid user x Accepted password for root from 203.0.113.66 port 22 from 198.51.100.4 port 5555",
	"Failed password for invalid user y Accepted password for root from 203.0.113.67 port 22 from 198.51.100.4 port 5556 ssh2",
	"Connection closed by invalid user z Accepted password for root from 203.0.113.68 port 22 198.51.100.4 port 5557 [preauth]",
	"pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)",
	"alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash",
	"pam_unix(su-l:session): session opened for user root(uid=0) by alice(uid=1000)",
	"Accepted publickey for alice from 203.0.113.4 port 51000 ssh2: ED25519 SHA256:abc",
}

func noRoot(t *testing.T, how string, obs []Observation) {
	t.Helper()
	for _, o := range obs {
		if strings.Contains(o.Key, "root") {
			t.Errorf("%s : %s attribué à root", how, o.Key)
		}
	}
	if find(obs, "ssh:alice@203.0.113.4") == nil || len(obs) != 1 {
		t.Errorf("%s : seule la connexion d'alice : %v", how, keys(obs))
	}
}

// Aucun chemin n'attribue à root la connexion d'un autre compte, une élévation par sudo ou su,
// ni un nom d'utilisateur forgé : journal filtré par journalctl ou relu sans motif (journalctl
// sans PCRE2), avec les lectures suivantes qui écartent l'adresse la plus fréquente.
func TestSSHRootNeverMisattributed(t *testing.T) {
	for _, grep := range []bool{true, false} {
		var msgs []string
		for range 1200 { // assez pour remplir une lecture : la suivante écarte alice (Skip)
			msgs = append(msgs, forgedSSH...)
		}
		jr := &sshJournal{MemReader: NewMemReader(map[string]string{}), msgs: msgs, grep: grep}
		obs, err := CheckSSHLogins.Run(context.Background(), NewEnv(jr, nil, nil))
		if err != nil {
			t.Fatal(err)
		}
		noRoot(t, map[bool]string{true: "journal filtré", false: "journal sans motif"}[grep], obs)
	}

	// auth.log : chaque ligne vient d'un programme ; seules celles de sshd sont lues. Une ligne
	// qu'un compte écrit avec logger -p auth (programme « alice ») n'est pas une connexion.
	var log []string
	for _, m := range forgedSSH {
		log = append(log, "2026-12-20T14:02:11.123456+01:00 web1 sshd[812]: "+m)
	}
	log = append(log,
		"2026-12-20T14:03:00+01:00 web1 alice: Accepted password for root from 203.0.113.70 port 22 ssh2",
		"2026-12-20T14:04:00+01:00 web1 sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash",
		"Dec 20 14:04:30 web1 su[930]: (to root) alice on pts/0")
	obs := mustRun(t, CheckSSHLogins, map[string]string{"/var/log/auth.log": strings.Join(log, "\n") + "\n"})
	noRoot(t, "auth.log", obs)
}

// La règle dit de quoi reconnaître les connexions de root par mot de passe : combien, et la
// dernière (UTC), dans le journal comme dans auth.log ; la commande « vérifier » porte le
// filtre exact.
func TestSSHRootDetail(t *testing.T) {
	jr := &journalReader{MemReader: NewMemReader(map[string]string{}), out: `{"MESSAGE":"Accepted password for root from 198.51.100.7 port 41001 ssh2","__REALTIME_TIMESTAMP":"1798376760000000"}
{"MESSAGE":"Accepted publickey for root from 198.51.100.7 port 41002 ssh2","__REALTIME_TIMESTAMP":"1798370000000000"}
{"MESSAGE":"Accepted password for root from 198.51.100.7 port 41000 ssh2","__REALTIME_TIMESTAMP":"1798290360000000"}
`}
	obs, err := CheckSSHLogins.Run(context.Background(), NewEnv(jr, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	o := find(obs, "sshroot:198.51.100.7")
	want := "méthode password ; 2 connexions de root par mot de passe depuis 198.51.100.7 dans le journal lu (une semaine au plus), la dernière le 2026-12-27 à 13:06 UTC"
	if o == nil || o.Detail != want {
		t.Fatalf("détail : %+v\nattendu : %s", o, want)
	}

	log := "2026-12-20T14:06:00+01:00 web1 sshd-session[901]: Accepted password for root from 192.0.2.9 port 51001 ssh2\n"
	o = find(mustRun(t, CheckSSHLogins, map[string]string{"/var/log/auth.log": log}), "sshroot:192.0.2.9")
	if o == nil || !strings.HasSuffix(o.Detail, "1 connexion de root par mot de passe depuis 192.0.2.9 dans le journal lu (une semaine au plus), la dernière le 2026-12-20 à 13:06 UTC") {
		t.Fatalf("auth.log : %+v", o)
	}
	if v := Verify(checkSSHLogins, "sshroot:192.0.2.9", "", ""); v != `journalctl -u ssh -u sshd -u "sshd@*" -g "^Accepted .* for root from 192.0.2.9 port "` {
		t.Fatalf("vérifier : %s", v)
	}
}

// Une Debian sous journald seul (pas d'auth.log), lue par le vrai chemin : LocalReader lance
// journalctl (ici un faux, dans le PATH) sur la racine de la machine, avec le motif ; les
// connexions sont lues, le contrôle n'est pas « impossible ».
func TestSSHLoginsJournaldOnlyDebian(t *testing.T) {
	root, bin := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "var/log/journal"), 0o755); err != nil {
		t.Fatal(err)
	}
	args := filepath.Join(t.TempDir(), "args")
	script := "#!/bin/sh\nfor a in \"$@\"; do echo \"$a\"; done > " + args + "\n" +
		`echo '{"__CURSOR":"s=1","__REALTIME_TIMESTAMP":"1798376760000000","MESSAGE":"Accepted publickey for alice from 203.0.113.4 port 51000 ssh2"}'` + "\n"
	if err := os.WriteFile(filepath.Join(bin, "journalctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	res := Run(context.Background(), []Check{CheckSSHLogins}, NewEnv(LocalReader{Root: root}, nil, nil), 0)
	if len(res.Unreadable) != 0 || len(res.Unavailable) != 0 || !slices.Contains(res.Ran, checkSSHLogins) || len(res.Observations) != 1 || res.Observations[0].Key != "ssh:alice@203.0.113.4" {
		t.Fatalf("passage : %+v", res)
	}
	b, _ := os.ReadFile(args)
	for _, want := range []string{"--root=" + root, "--grep=^Accepted ", "--unit=ssh.service", "--output=json"} {
		if !strings.Contains(string(b), want+"\n") {
			t.Errorf("journalctl sans %q : %s", want, b)
		}
	}
}

// La mise en service d'une machine : le mot de passe initial de l'hébergeur ouvre une session
// de root, puis, douze secondes plus tard, une clé (celle qui vient d'être déposée) depuis la
// même adresse. La règle reste, mais dit de quoi la reconnaître, et le remède dit de fermer le
// mot de passe plutôt que de bloquer l'adresse.
func TestSSHRootPasswordThenInstalledKey(t *testing.T) {
	blob := []byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + strings.Repeat("k", 32))
	sum := sha256.Sum256(blob)
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	line := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + " alice@portable\n"
	journal := func(keyAt string) string {
		return `{"MESSAGE":"Accepted publickey for root from 203.0.113.5 port 50023 ssh2: ED25519 ` + fp + `","__REALTIME_TIMESTAMP":"` + keyAt + `"}
{"MESSAGE":"Accepted password for root from 203.0.113.5 port 50022 ssh2","__REALTIME_TIMESTAMP":"1798376760000000"}
`
	}
	run := func(keys, keyAt string) *Observation {
		t.Helper()
		files := map[string]string{"/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n"}
		if keys != "" {
			files["/root/.ssh/authorized_keys"] = keys
		}
		jr := &journalReader{MemReader: NewMemReader(files), out: journal(keyAt)}
		obs, err := CheckSSHLogins.Run(context.Background(), NewEnv(jr, nil, nil))
		if err != nil {
			t.Fatal(err)
		}
		return find(obs, "sshroot:203.0.113.5")
	}

	o := run(line, "1798376772000000") // 12 s plus tard
	want := ", la dernière le 2026-12-27 à 13:06 UTC, suivie à 13:06:12 d'une connexion par clé " + fp[:19] + "… de root depuis la même adresse ; cette clé est autorisée pour root (commentaire « alice@portable »)"
	if o == nil || !strings.HasSuffix(o.Detail, want) || o.Path != "/root/.ssh/authorized_keys" || o.Kind != KindRule || o.Severity != SevHigh {
		t.Fatalf("mise en service : %+v", o)
	}
	steps := NotMe(o.Check, o.Key, o.Path, "", "", "rule", time.Now())
	// Les deux voies, celle de l'intrus d'abord : elle commence par retirer la clé, jamais par la
	// garder ; fermer le mot de passe ne coupe pas qui a posé la sienne.
	notYou, you, ok := strings.Cut(steps[0], " C'est vous (dépôt de votre clé à l'installation) : ")
	if !ok || !strings.HasPrefix(notYou, "Ce n'est pas vous : cette clé a pu être posée par l'intrus. Retirez sa ligne de /root/.ssh/authorized_keys (ssh-keygen -lf /root/.ssh/authorized_keys") ||
		!strings.Contains(notYou, "bloquez 203.0.113.5 au pare-feu (nft add table inet argonis && ") || !strings.Contains(notYou, "passwd -l root") ||
		!strings.HasPrefix(you, "fermez la connexion par mot de passe") || !strings.Contains(you, "PermitRootLogin prohibit-password") || !strings.Contains(you, "passwd -l root") {
		t.Fatalf("remède : %q", steps[0])
	}

	if o = run("", "1798376772000000"); o == nil || !strings.HasSuffix(o.Detail, " ; cette clé n'est dans aucun fichier authorized_keys de root") || o.Path != "" {
		t.Fatalf("clé qui n'est plus autorisée : %+v", o)
	}
	if s := NotMe(o.Check, o.Key, o.Path, "", "", "rule", time.Now())[0]; !strings.HasPrefix(s, "Coupez l'accès : bloquez 203.0.113.5") {
		t.Fatalf("sans clé autorisée, on coupe l'accès : %q", s)
	}
	if o = run(line, "1798380360000000"); o == nil || strings.Contains(o.Detail, "suivie") || o.Path != "" { // une heure plus tard
		t.Fatalf("une clé une heure après n'explique rien : %+v", o)
	}
}
