package intrusion

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const procHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

func TestPortsParsesTCPAndUDP(t *testing.T) {
	f := map[string]string{
		"/proc/net/tcp": procHeader +
			"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0\n" +
			"   1: 0100007F:1F90 0100007F:D2A0 01 00000000:00000000 00:00000000 00000000     0        0 2 1 0\n",
		"/proc/net/tcp6": procHeader +
			"   0: 00000000000000000000000000000000:192B 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3 1 0\n",
		"/proc/net/udp": procHeader +
			"   0: 0100007F:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 4 2 0\n",
	}
	obs := mustRun(t, CheckPorts, f)
	got := strings.Join(sorted(keys(obs)), ",")
	if got != "tcp:0.0.0.0:22,tcp:[::]:6443,udp:127.0.0.1:68" {
		t.Fatalf("keys = %s", got)
	}
	if o := find(obs, "tcp:0.0.0.0:22"); o.Kind != KindState || o.Fingerprint != o.Key {
		t.Fatalf("obs = %+v", o)
	}
	if CheckPorts.Removal {
		t.Fatal("un port qui se ferme n'est pas un changement")
	}
}

func TestPortsAllMissingUnreadable(t *testing.T) {
	_, _, err := runCheck(t, CheckPorts, map[string]string{})
	if !isUnreadable(err) {
		t.Fatalf("err = %v", err)
	}
}

const authLog = `Dec 16 03:00:01 vm sshd[1]: Accepted publickey for alice from 10.0.0.5 port 50000 ssh2: ED25519 SHA256:xxx
Dec 16 03:00:02 vm sshd[2]: Failed password for root from 203.0.113.9 port 4444 ssh2
Dec 16 03:00:03 vm sshd[3]: Accepted publickey for alice from 10.0.0.5 port 50001 ssh2: ED25519 SHA256:xxx
Dec 16 03:00:04 vm sshd[4]: Accepted publickey for deploy from 10.0.0.9 port 50002 ssh2
`

func TestSSHLoginsParse(t *testing.T) {
	obs := mustRun(t, CheckSSHLogins, map[string]string{"/var/log/auth.log": authLog})
	got := strings.Join(sorted(keys(obs)), ",")
	if got != "ssh:alice@10.0.0.5,ssh:deploy@10.0.0.9" {
		t.Fatalf("keys = %s", got)
	}
	if CheckSSHLogins.Removal {
		t.Fatal("une adresse qui sort du journal n'est pas un changement")
	}
}

func TestSSHRootPasswordRule(t *testing.T) {
	log := "Dec 16 03:00:01 vm sshd[1]: Accepted password for root from 198.51.100.7 port 22 ssh2\n" +
		"Dec 16 03:00:02 vm sshd[1]: Accepted publickey for root from 10.0.0.5 port 22 ssh2\n"
	obs := mustRun(t, CheckSSHLogins, map[string]string{"/var/log/auth.log": log})
	if o := find(obs, "sshroot:198.51.100.7"); o == nil || o.Kind != KindRule || o.Severity != SevHigh {
		t.Fatalf("keys = %v", keys(obs))
	}
	if find(obs, "sshroot:10.0.0.5") != nil {
		t.Fatal("root par clé n'est pas une règle")
	}
}

// Sans journal d'authentification ni journald lisible, le contrôle est indisponible ici :
// ni « impossible » (la machine resterait non vérifiée pour toujours), ni « propre ».
func TestSSHLogMissingUnavailable(t *testing.T) {
	_, _, err := runCheck(t, CheckSSHLogins, map[string]string{})
	if !errors.Is(err, ErrUnavailable) || isUnreadable(err) || !strings.Contains(err.Error(), "journal") {
		t.Fatalf("err = %v", err)
	}
	res := Run(context.Background(), []Check{CheckSSHLogins}, NewEnv(NewMemReader(map[string]string{}), nil, nil), 0)
	if len(res.Unreadable) != 0 || res.Unavailable[checkSSHLogins] == "" || len(res.Ran) != 0 {
		t.Fatalf("résultat : %+v", res)
	}
}

// journalReader simule une machine sous journald seul (Debian 13) : pas d'auth.log.
type journalReader struct {
	*MemReader

	out   string
	err   error
	units []string
}

func (j *journalReader) Journal(_ context.Context, units []string, _ int, _ int64) ([]byte, error) {
	j.units = units
	return []byte(j.out), j.err
}

func TestSSHLoginsFromJournald(t *testing.T) {
	jr := &journalReader{MemReader: NewMemReader(map[string]string{}), out: `{"__CURSOR":"s=1","MESSAGE":"Accepted publickey for alice from 203.0.113.4 port 50022 ssh2: ED25519 SHA256:abc"}
{"MESSAGE":"Accepted password for root from 198.51.100.7 port 41000 ssh2"}
{"MESSAGE":[65,99,99,101,112,116,101,100,32,112,117,98,108,105,99,107,101,121,32,102,111,114,32,98,111,98,32,102,114,111,109,32,49,48,46,48,46,48,46,57,32,112,111,114,116,32,49,32,115,115,104,50,255]}
{"MESSAGE":"Connection closed by 10.0.0.1 port 2222"}
{"MESSAGE":"Accepted publickey for carol from 10.0.0.`}
	obs, err := CheckSSHLogins.Run(context.Background(), NewEnv(jr, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"ssh:alice@203.0.113.4", "ssh:root@198.51.100.7", "sshroot:198.51.100.7", "ssh:bob@10.0.0.9"} {
		if find(obs, k) == nil {
			t.Errorf("%s absent : %v", k, keys(obs))
		}
	}
	if len(obs) != 4 {
		t.Errorf("la ligne coupée par la limite de lecture doit être ignorée : %v", keys(obs))
	}
	if strings.Join(jr.units, ",") != "ssh.service,sshd.service,sshd@*.service,ssh@*.service" {
		t.Errorf("unités lues : %v", jr.units)
	}
	if o := find(obs, "ssh:alice@203.0.113.4"); o.Reason == "" || o.Expected {
		t.Errorf("une connexion est à regarder : %+v", o)
	}
}

func TestSSHLoginsAuthLogBeforeJournald(t *testing.T) {
	jr := &journalReader{MemReader: NewMemReader(map[string]string{
		"/var/log/secure": "Dec 16 03:00:00 h sshd[1]: Accepted publickey for dave from 192.0.2.1 port 1 ssh2",
	}), out: `{"MESSAGE":"Accepted publickey for eve from 192.0.2.2 port 1 ssh2"}`}
	obs, err := CheckSSHLogins.Run(context.Background(), NewEnv(jr, nil, nil))
	if err != nil || find(obs, "ssh:dave@192.0.2.1") == nil || find(obs, "ssh:eve@192.0.2.2") != nil {
		t.Fatalf("le fichier de syslog prime : %v %v", keys(obs), err)
	}
}

// Scénario de la relecture : journald présent sur la machine mais illisible d'ici (journalctl
// absent ou supprimé, lecteur Incus qui ne sait pas le lire) : le contrôle est impossible, la
// machine reste non vérifiée. Seule une machine sans aucun journal le rend indisponible.
func TestSSHLoginsJournaldPresentButUnreadable(t *testing.T) {
	for _, dir := range journalDirs {
		files := map[string]string{dir + "/0123/system.journal": "binaire"}
		for name, r := range map[string]Reader{
			"lecteur sans journald":  NewMemReader(files),
			"journalctl introuvable": &journalReader{MemReader: NewMemReader(files), err: ErrUnsupported},
		} {
			res := Run(context.Background(), []Check{CheckSSHLogins}, NewEnv(r, nil, nil), 0)
			if res.Unreadable[checkSSHLogins] == "" || len(res.Unavailable) != 0 || !strings.Contains(res.Unreadable[checkSSHLogins], dir) {
				t.Errorf("%s, %s : %+v", dir, name, res)
			}
		}
	}
}

// journalctl présent mais en échec : le contrôle est impossible, pas indisponible.
func TestSSHLoginsJournaldFailureUnreadable(t *testing.T) {
	jr := &journalReader{MemReader: NewMemReader(map[string]string{"/var/log/journal/x/system.journal": "j"}), err: errors.New("journalctl : Failed to open journal")}
	_, err := CheckSSHLogins.Run(context.Background(), NewEnv(jr, nil, nil))
	if err == nil || errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
	res := Run(context.Background(), []Check{CheckSSHLogins}, NewEnv(jr, nil, nil), 0)
	if res.Unreadable[checkSSHLogins] == "" {
		t.Fatalf("résultat : %+v", res)
	}
}

func TestSSHLogTooBigUnreadable(t *testing.T) {
	big := map[string]string{"/var/log/auth.log": strings.Repeat("x", 5<<20)}
	r := NewMemReader(big)
	e := NewEnv(r, nil, nil)
	_, err := CheckSSHLogins.Run(nil2ctx(), e)
	if !isUnreadable(err) {
		t.Fatalf("err = %v", err)
	}
	if _, b := e.Counters(); b > MaxFile+1 {
		t.Fatalf("%d octets lus pour un journal refusé", b)
	}
}

func TestSSHLogUsesTailWhenAvailable(t *testing.T) {
	r := NewMemReader(map[string]string{"/var/log/auth.log": strings.Repeat("x\n", 3<<20) + authLog})
	r.SupportTail = true
	e := NewEnv(r, nil, nil)
	obs, err := CheckSSHLogins.Run(nil2ctx(), e)
	if err != nil || find(obs, "ssh:alice@10.0.0.5") == nil {
		t.Fatalf("obs=%v err=%v", keys(obs), err)
	}
	if _, b := e.Counters(); b > MaxTail {
		t.Fatalf("%d octets lus, plafond %d", b, MaxTail)
	}
}

func TestPortsSkipEphemeralNoise(t *testing.T) {
	f := map[string]string{
		"/proc/net/tcp": procHeader +
			"   0: 0100007F:9C40 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0\n" +
			"   1: 00000000:9C40 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0\n",
		"/proc/net/udp": procHeader +
			"   0: 00000000:B000 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 3 2 0\n",
	}
	got := strings.Join(sorted(keys(mustRun(t, CheckPorts, f))), ",")
	if got != "tcp:0.0.0.0:40000" {
		t.Fatalf("keys = %s (un port TCP ouvert à tous reste suivi ; boucle locale éphémère et UDP éphémère non)", got)
	}
}

func TestPortsEmptyProcIsUnreadable(t *testing.T) {
	_, _, err := runCheck(t, CheckPorts, map[string]string{"/proc/net/tcp": "", "/proc/net/udp": ""})
	if !isUnreadable(err) {
		t.Fatalf("un /proc/net vide n'est pas « aucun port » : err = %v", err)
	}
}
