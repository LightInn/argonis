package intrusion

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// decodeAddr lit une adresse de /proc/net/{tcp,udp}[6] : « HEXIP:HEXPORT », les mots de
// l'adresse étant écrits dans l'ordre des octets de la machine (petit-boutiste).
func decodeAddr(s string) (host string, port uint64, ok bool) {
	ipHex, portHex, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0, false
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil || (len(ipHex) != 8 && len(ipHex) != 32) {
		return "", 0, false
	}
	raw := make([]byte, len(ipHex)/2)
	for i := range raw {
		v, err := strconv.ParseUint(ipHex[2*i:2*i+2], 16, 8)
		if err != nil {
			return "", 0, false
		}
		raw[i] = byte(v)
	}
	for w := 0; w+4 <= len(raw); w += 4 { // chaque mot de 32 bits est inversé
		raw[w], raw[w+1], raw[w+2], raw[w+3] = raw[w+3], raw[w+2], raw[w+1], raw[w]
	}
	return net.IP(raw).String(), port, true
}

func hostPort(host string, port uint64) string {
	if strings.Contains(host, ":") {
		return fmt.Sprintf("[%s]:%d", host, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}

// CheckPorts suit les ports en écoute (TCP en état LISTEN, UDP en état « non connecté »).
// Un port qui se ferme n'est pas un changement : seul un nouveau port compte.
var CheckPorts = Check{ID: checkPorts, Removal: false, Run: func(ctx context.Context, e *Env) ([]Observation, error) {
	var out []Observation
	seen := map[string]bool{}
	found := 0
	for _, f := range []struct{ file, proto, state string }{
		{protoTCP, protoTCP, "0A"}, {"tcp6", protoTCP, "0A"}, {protoUDP, protoUDP, "07"}, {"udp6", protoUDP, "07"},
	} {
		b, err := e.Read(ctx, "/proc/net/"+f.file)
		if skippable(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("/proc/net/%s : %w", f.file, err)
		}
		lines := strings.Split(string(b), "\n")
		if !strings.Contains(lines[0], "local_address") { // un fichier vide n'est pas « aucun port »
			return nil, fmt.Errorf("/proc/net/%s vide ou illisible : %w", f.file, ErrUnreadable)
		}
		found++
		for i, l := range lines {
			fl := strings.Fields(l)
			if i == 0 || len(fl) < 4 || fl[3] != f.state {
				continue
			}
			host, port, ok := decodeAddr(fl[1])
			if !ok {
				continue
			}
			// Bruit : les ports éphémères de la boucle locale (CRI de containerd…) et l'UDP éphémère
			// changent chaque jour. Un port TCP ouvert à tout le réseau reste toujours suivi.
			if port >= 32768 && (f.proto == protoUDP || host == "127.0.0.1" || host == "::1") {
				continue
			}
			addr := hostPort(host, port)
			key := f.proto + ":" + addr
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, Observation{
				Check: checkPorts, Key: key, Kind: KindState, Severity: SevMedium,
				Title: "Port " + f.proto + " en écoute : " + addr, Detail: "en écoute sur " + addr, Fingerprint: key,
				Reason: portReason(f.proto, host, port),
			})
		}
	}
	if found == 0 {
		return nil, fmt.Errorf("/proc/net illisible : %w", ErrUnreadable)
	}
	return out, nil
}}

// usualPorts : services qu'un port désigne d'ordinaire. Ce n'est qu'un indice pour relire :
// rattacher un port au programme qui l'ouvre demanderait de parcourir /proc.
var usualPorts = map[string]string{
	"tcp:22": "SSH", "tcp:25": "courrier (SMTP)", "tcp:53": "DNS", "udp:53": "DNS", "udp:67": "serveur DHCP",
	"udp:68": "client DHCP", "tcp:80": "web (HTTP)", "tcp:443": "web (HTTPS)", "udp:443": "web (HTTP/3)",
	"udp:123": "heure (NTP)", "udp:323": "heure (chrony)", "udp:546": "client DHCPv6", "tcp:5355": "noms locaux (LLMNR)",
	"udp:5355": "noms locaux (LLMNR)", "udp:5353": "noms locaux (mDNS)", "tcp:6443": "API Kubernetes", "tcp:10250": "kubelet",
	"tcp:8443": "API Incus", "tcp:2375": "API Docker sans chiffrement", "tcp:2376": "API Docker",
}

// portReason dit qui peut joindre le port et, s'il est courant, ce qu'il sert d'ordinaire.
func portReason(proto, host string, port uint64) string {
	r := "ouvert à tout le réseau"
	switch {
	case strings.HasPrefix(host, "127.") || host == "::1":
		r = "local seulement (boucle locale)"
	case host != "0.0.0.0" && host != "::":
		r = "ouvert sur l'adresse " + host
	}
	if s, ok := usualPorts[fmt.Sprintf("%s:%d", proto, port)]; ok {
		r += ", d'ordinaire " + s
	}
	return r + " : vérifiez que vous l'attendez"
}

var sshAccepted = regexp.MustCompile(`Accepted (\S+) for (\S+) from (\S+) port \d+`)

// authLogs : journaux d'authentification de syslog (Debian et Ubuntu, puis Fedora et RHEL).
var authLogs = []string{"/var/log/auth.log", "/var/log/secure"}

// sshUnits : unités du serveur SSH (Debian et Ubuntu, puis les autres).
var sshUnits = []string{"ssh.service", "sshd.service"}

// journalEntries : entrées du journal de systemd lues au plus, les plus récentes.
const journalEntries = 2000

// CheckSSHLogins suit qui se connecte en SSH et d'où, et signale un accès root par mot de
// passe. Il lit la fin du journal d'authentification de syslog ; à défaut (Debian 12 et
// suivantes n'en ont plus : journald seul), le journal de systemd. Un journal trop gros rend le
// contrôle impossible : il n'est jamais lu en entier. Une machine qui n'offre aucun des deux
// rend le contrôle « indisponible ici », sans la déclarer pour autant non vérifiée.
var CheckSSHLogins = Check{ID: checkSSHLogins, Removal: false, Run: func(ctx context.Context, e *Env) ([]Observation, error) {
	lines, err := sshLogLines(ctx, e)
	if err != nil {
		return nil, err
	}
	return sshLoginObs(lines), nil
}}

func sshLogLines(ctx context.Context, e *Env) ([]string, error) {
	var tooBig error
	for _, p := range authLogs {
		b, err := e.Tail(ctx, p)
		switch {
		case err == nil:
			return strings.Split(string(b), "\n"), nil
		case errors.Is(err, ErrTooLarge):
			tooBig = fmt.Errorf("%s trop gros pour être lu sans coût : %w", p, ErrUnreadable)
		case !skippable(err):
			return nil, fmt.Errorf("%s : %w", p, err)
		}
	}
	b, err := e.Journal(ctx, sshUnits, journalEntries)
	switch {
	case err == nil:
		return journalMessages(b), nil
	case tooBig != nil:
		return nil, tooBig
	}
	// Le journal de systemd n'est pas lisible d'ici. S'il existe sur la machine, le contrôle est
	// impossible (machine non vérifiée) : on ne perd pas le suivi des connexions sans le dire.
	// Seule une machine sans aucun journal rend le contrôle indisponible.
	dir, serr := journalDir(ctx, e)
	switch {
	case serr != nil:
		return nil, fmt.Errorf("journal de systemd : %w ; %w", serr, ErrUnreadable)
	case dir != "":
		return nil, fmt.Errorf("pas de journal d'authentification, et le journal de systemd (%s) n'est pas lisible d'ici : %w : %w", dir, err, ErrUnreadable)
	}
	return nil, fmt.Errorf("aucun journal sur cette machine (ni %s, ni journal de systemd) : %w", strings.Join(authLogs, ", "), ErrUnavailable)
}

// journalDirs : où journald écrit, de façon persistante ou non.
var journalDirs = []string{"/var/log/journal", "/run/log/journal"}

// journalDir rend le premier dossier de journald présent, ou "" s'il n'y en a aucun.
func journalDir(ctx context.Context, e *Env) (string, error) {
	for _, d := range journalDirs {
		_, err := e.Stat(ctx, d)
		switch {
		case err == nil:
			return d, nil
		case !errors.Is(err, ErrNotExist):
			return "", fmt.Errorf("%s : %w", d, err)
		}
	}
	return "", nil
}

// journalMessages extrait le champ MESSAGE de chaque ligne de « journalctl --output=json ».
// Un message qui n'est pas de l'UTF-8 y est un tableau d'octets. Une ligne illisible (la
// dernière, coupée par la limite de lecture) est ignorée.
func journalMessages(b []byte) []string {
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		var ent struct {
			Message json.RawMessage `json:"MESSAGE"`
		}
		if l == "" || json.Unmarshal([]byte(l), &ent) != nil || len(ent.Message) == 0 {
			continue
		}
		var s string
		if json.Unmarshal(ent.Message, &s) != nil {
			var raw []byte // un tableau JSON de nombres de 0 à 255
			if json.Unmarshal(ent.Message, &raw) != nil {
				continue
			}
			s = string(raw)
		}
		out = append(out, s)
	}
	return out
}

func sshLoginObs(lines []string) []Observation {
	var out []Observation
	seen := map[string]bool{}
	for _, l := range lines {
		m := sshAccepted.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		method, acct, ip := m[1], m[2], m[3]
		if key := "ssh:" + acct + "@" + ip; !seen[key] {
			seen[key] = true
			out = append(out, Observation{
				Check: checkSSHLogins, Key: key, Kind: KindState, Severity: SevMedium,
				Title: "Connexion SSH de " + acct + " depuis " + ip, Detail: "dernières connexions du journal, méthode " + method, Fingerprint: key,
				Reason: "connexion réussie vue dans le journal : vérifiez que c'était vous",
			})
		}
		if key := "sshroot:" + ip; acct == rootUser && (method == "password" || strings.HasPrefix(method, "keyboard-interactive")) && !seen[key] {
			seen[key] = true
			out = append(out, Observation{
				Check: checkSSHLogins, Key: key, Kind: KindRule, Severity: SevHigh,
				Title: "Connexion de root par mot de passe depuis " + ip, Detail: "méthode " + method,
			})
		}
	}
	return out
}
