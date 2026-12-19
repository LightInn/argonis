package intrusion

import (
	"context"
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
var CheckPorts = Check{ID: "ports", Removal: false, Run: func(ctx context.Context, e *Env) ([]Observation, error) {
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
				Check: "ports", Key: key, Kind: KindState, Severity: SevMedium,
				Title: "Port " + f.proto + " en écoute : " + addr, Detail: "en écoute sur " + addr, Fingerprint: key,
			})
		}
	}
	if found == 0 {
		return nil, fmt.Errorf("/proc/net illisible : %w", ErrUnreadable)
	}
	return out, nil
}}

var sshAccepted = regexp.MustCompile(`Accepted (\S+) for (\S+) from (\S+) port \d+`)

// CheckSSHLogins suit qui se connecte en SSH et d'où (fin du journal d'authentification), et
// signale un accès root par mot de passe. Un journal absent ou trop gros rend le contrôle
// impossible : il n'est jamais lu en entier.
var CheckSSHLogins = Check{ID: checkSSHLogins, Removal: false, Run: func(ctx context.Context, e *Env) ([]Observation, error) {
	b, err := e.Tail(ctx, "/var/log/auth.log")
	switch {
	case errors.Is(err, ErrNotExist):
		return nil, fmt.Errorf("journal d'authentification absent (journald seul ?) : %w", ErrUnreadable)
	case errors.Is(err, ErrTooLarge):
		return nil, fmt.Errorf("journal d'authentification trop gros pour être lu sans coût : %w", ErrUnreadable)
	case err != nil:
		return nil, fmt.Errorf("journal d'authentification : %w", err)
	}
	var out []Observation
	seen := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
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
	return out, nil
}}
