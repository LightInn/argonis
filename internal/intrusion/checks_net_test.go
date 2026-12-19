package intrusion

import (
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

func TestSSHLogMissingUnreadable(t *testing.T) {
	_, _, err := runCheck(t, CheckSSHLogins, map[string]string{})
	if !isUnreadable(err) || !strings.Contains(err.Error(), "journal") {
		t.Fatalf("err = %v", err)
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
