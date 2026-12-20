// Package netlimit borne le nombre de connexions ouvertes par une même adresse sur un port
// public. Sans cela, une seule machine qui ouvre des connexions lentes épuise les
// descripteurs de fichiers du processus web (LimitNOFILE=2048), et avec eux le dashboard,
// l'API desktop et la réception des secondaires, qui partagent ce processus.
package netlimit

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
)

// PerAddr est le nombre de connexions simultanées permises à une adresse (IPv6 : à un /64).
// Un navigateur en ouvre six, l'application desktop et un secondaire une ou deux.
const PerAddr = 64

// Key regroupe une adresse comme le font les limites : une adresse IPv6 compte pour son /64,
// que son titulaire peut parcourir à volonté.
func Key(ip string) string {
	p := net.ParseIP(ip)
	if p == nil || p.To4() != nil {
		return ip
	}
	return p.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// ParsePrefixes lit une liste de réseaux (CIDR) ou d'adresses, séparés par des virgules,
// des points-virgules ou des blancs : ARGONIS_TRUSTED_PROXIES.
func ParsePrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' }) {
		if p, err := netip.ParsePrefix(f); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil {
			return nil, fmt.Errorf("%q : ni réseau (172.16.0.0/12) ni adresse", f)
		}
		out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	return out, nil
}

// Trusted dit si ip est la boucle locale ou appartient à l'un des réseaux de confiance.
func Trusted(ip string, trusted []netip.Prefix) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	if a.IsLoopback() {
		return true
	}
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Listen enveloppe l : au-delà de max connexions ouvertes par une adresse, les suivantes
// sont fermées dès l'acceptation. Les connexions locales et celles des proxys de confiance
// (trusted) ne sont pas comptées : un proxy inverse porte celles de tous les visiteurs.
func Listen(l net.Listener, limit int, trusted []netip.Prefix) net.Listener {
	return &listener{Listener: l, max: limit, trusted: trusted, open: map[string]int{}}
}

type listener struct {
	net.Listener

	max     int
	trusted []netip.Prefix
	mu      sync.Mutex
	open    map[string]int
}

func (l *listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		key, ok := l.admit(c.RemoteAddr())
		if !ok {
			_ = c.Close()
			continue
		}
		if key == "" {
			return c, nil
		}
		return &conn{Conn: c, release: func() { l.release(key) }}, nil
	}
}

// admit compte une connexion ; key vide : connexion locale, non comptée.
func (l *listener) admit(a net.Addr) (key string, ok bool) {
	host, _, err := net.SplitHostPort(a.String())
	if err != nil {
		host = a.String()
	}
	if Trusted(host, l.trusted) {
		return "", true
	}
	key = Key(host)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open[key] >= l.max {
		return "", false
	}
	l.open[key]++
	return key, true
}

func (l *listener) release(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.open[key]--
	if l.open[key] <= 0 {
		delete(l.open, key)
	}
}

// conn rend sa place à la fermeture (une seule fois, même fermée deux fois).
type conn struct {
	net.Conn

	once    sync.Once
	release func()
}

func (c *conn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
