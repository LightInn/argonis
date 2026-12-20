package netlimit

import (
	"errors"
	"net"
	"testing"
)

type fakeAddr string

func (fakeAddr) Network() string  { return "tcp" }
func (a fakeAddr) String() string { return string(a) }

type fakeConn struct {
	net.Conn

	addr   string
	closed bool
}

func (c *fakeConn) RemoteAddr() net.Addr { return fakeAddr(c.addr) }
func (c *fakeConn) Close() error         { c.closed = true; return nil }

// fakeListener rend les connexions de addrs, dans l'ordre, puis une erreur.
type fakeListener struct {
	net.Listener

	conns []*fakeConn
}

func (l *fakeListener) Accept() (net.Conn, error) {
	if len(l.conns) == 0 {
		return nil, errors.New("fin")
	}
	c := l.conns[0]
	l.conns = l.conns[1:]
	return c, nil
}

func accept(t *testing.T, l net.Listener, fake *fakeListener, addr string) (net.Conn, *fakeConn) {
	t.Helper()
	fc := &fakeConn{addr: addr}
	fake.conns = append(fake.conns, fc)
	c, err := l.Accept()
	if err != nil {
		return nil, fc
	}
	return c, fc
}

func TestPerAddrLimit(t *testing.T) {
	fake := &fakeListener{}
	l := Listen(fake, 2, nil)
	a1, _ := accept(t, l, fake, "203.0.113.5:1000")
	accept(t, l, fake, "203.0.113.5:1001")
	// La troisième de la même adresse est fermée ; Accept passe à la suivante.
	third := &fakeConn{addr: "203.0.113.5:1002"}
	other := &fakeConn{addr: "198.51.100.1:1000"}
	fake.conns = append(fake.conns, third, other)
	c, err := l.Accept()
	if err != nil || c.RemoteAddr().String() != other.addr || !third.closed {
		t.Fatalf("la connexion en trop doit être fermée et la suivante acceptée : %v %v", c, err)
	}
	// Une place libérée se reprend.
	_ = a1.Close()
	_ = a1.Close()
	if c, _ := accept(t, l, fake, "203.0.113.5:1003"); c == nil {
		t.Fatal("place libérée non reprise")
	}
	if _, fc := accept(t, l, fake, "203.0.113.5:1004"); !fc.closed {
		t.Fatal("une double fermeture a rendu deux places")
	}
}

func TestIPv6PrefixAndLoopback(t *testing.T) {
	fake := &fakeListener{}
	l := Listen(fake, 1, nil)
	accept(t, l, fake, "[2001:db8:1:2::1]:1000")
	if _, fc := accept(t, l, fake, "[2001:db8:1:2::ffff]:1000"); !fc.closed {
		t.Fatal("une autre adresse du même /64 contourne la limite")
	}
	for i := range 5 {
		if _, fc := accept(t, l, fake, "127.0.0.1:"+string(rune('0'+i))); fc.closed {
			t.Fatal("un proxy local ne doit pas être limité")
		}
	}
}

// Un proxy inverse de confiance (réseau Docker, réseau local) porte les connexions de tous
// les visiteurs : il n'est pas limité ; une autre adresse privée l'est.
func TestTrustedProxies(t *testing.T) {
	trusted, err := ParsePrefixes("172.16.0.0/12, 192.168.1.10 ;fd00::/8")
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeListener{}
	l := Listen(fake, 1, trusted)
	for _, addr := range []string{"172.18.0.5:1", "172.18.0.5:2", "192.168.1.10:1", "192.168.1.10:2", "[fd00::3]:1", "[fd00::3]:2"} {
		if _, fc := accept(t, l, fake, addr); fc.closed {
			t.Fatalf("%s : proxy de confiance limité", addr)
		}
	}
	accept(t, l, fake, "192.168.1.11:1")
	if _, fc := accept(t, l, fake, "192.168.1.11:2"); !fc.closed {
		t.Fatal("une adresse privée hors liste échappe à la limite")
	}
	if _, err := ParsePrefixes("172.16.0.0/12, traefik"); err == nil {
		t.Fatal("entrée invalide acceptée")
	}
}
