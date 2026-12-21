package services

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// fakeProc construit un faux /proc : sockets en écoute et processus avec leurs descripteurs.
type fakeProc struct {
	t    *testing.T
	root string
}

func newFakeProc(t *testing.T) *fakeProc {
	t.Helper()
	root := t.TempDir()
	f := &fakeProc{t, root}
	f.write("net/tcp", `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   112        0 1001 1 0000000000000000 100 0 0 10 0
   1: 0100007F:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000   112        0 1002 1 0000000000000000 100 0 0 10 0
   2: 0100007F:6989 00000000:0000 0A 00000000:00000000 00:00000000 00000000   112        0 1003 1 0000000000000000 100 0 0 10 0
   3: 0100007F:1538 0100007F:C000 01 00000000:00000000 00:00000000 00000000   112        0 1004 1 0000000000000000 100 0 0 10 0
`)
	f.write("net/tcp6", `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2001 1 0000000000000000 100 0 0 10 0
`)
	f.link("1/ns/mnt", "mnt:[4026531841]")
	return f
}

func (f *fakeProc) write(rel, body string) {
	p := filepath.Join(f.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeProc) link(rel, target string) {
	p := filepath.Join(f.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		f.t.Fatal(err)
	}
}

// proc ajoute un processus : nom, exécutable, inodes de ses sockets, espace de montage.
func (f *fakeProc) proc(pid, comm, exe, ns string, inodes ...string) {
	f.write(pid+"/comm", comm+"\n")
	f.link(pid+"/exe", exe)
	f.link(pid+"/ns/mnt", ns)
	f.write(pid+"/fd/.keep", "")
	f.link(pid+"/fd/0", "/dev/null")
	for i, in := range inodes {
		f.link(pid+"/fd/"+string(rune('3'+i)), "socket:["+in+"]")
	}
}

const hostNS = "mnt:[4026531841]"

func deb(name, version, src string) report.Package {
	return report.Package{Ecosystem: "Debian:12", Name: src, Version: version, PURL: "pkg:deb/debian/" + name + "@" + version + "?arch=amd64&distro=bookworm&source=" + src}
}

func TestDetectFromFakeProc(t *testing.T) {
	f := newFakeProc(t)
	f.proc("100", "postgres", "/usr/lib/postgresql/15/bin/postgres", hostNS, "1001")
	f.proc("101", "postgres", "/usr/lib/postgresql/15/bin/postgres", hostNS) // processus fils
	f.proc("200", "redis-server", "/usr/bin/redis-server", hostNS, "1002")
	f.proc("300", "nginx", "/usr/sbin/nginx", hostNS, "2001")
	f.proc("400", "mongod", "/usr/bin/mongod", "mnt:[4026532999]", "1001") // dans un conteneur : ignoré
	f.link("1/ns/pid", hostPID)
	f.link("400/ns/pid", otherPID)
	f.proc("500", "bash", "/usr/bin/bash", hostNS)
	procs, ok := ReadProc(f.root)
	if !ok {
		t.Fatal("faux /proc illisible")
	}
	if len(procs) != 4 {
		t.Fatalf("processus du catalogue : %+v", procs)
	}
	pkgs := []report.Package{
		deb("postgresql-15", "15.4-1.pgdg120+1", "postgresql-15"),
		deb("postgresql-client-15", "15.4-1.pgdg120+1", "postgresql-15"),
		deb("postgresql", "15+248", "postgresql-common"), // métapaquet
		deb("postgresql-13", "13.12-0+deb11u1", "postgresql-13"),
		deb("redis-server", "5:7.0.15-1~deb12u1", "redis"),
		deb("redis-tools", "5:7.0.15-1~deb12u1", "redis"),
		deb("nginx", "1.22.1-9", "nginx"),
		deb("mariadb-server", "1:10.11.6-0+deb12u1", "mariadb"),
		deb("mariadb-server-core", "1:10.11.6-0+deb12u1", "mariadb"),
		deb("mongodb-org-server", "7.0.5", "mongodb-org-server"),
		deb("libc6", "2.36-9", "glibc"),
	}
	got := Detect(pkgs, procs, true)
	want := []report.Service{
		{Name: "postgresql", Version: "13.12", Package: "postgresql-13", Source: "postgresql-13", Ecosystem: "Debian:12", State: StateStopped},
		{Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15", Ecosystem: "Debian:12", State: StateRunning, Listen: []string{"0.0.0.0:5432"}, Vendor: true},
		{Name: "mariadb", Version: "10.11.6", Package: "mariadb-server", Source: "mariadb", Ecosystem: "Debian:12", State: StateStopped},
		{Name: "mongodb", Version: "7.0.5", Package: "mongodb-org-server", Source: "mongodb-org-server", Ecosystem: "Debian:12", State: StateStopped, Vendor: true},
		{Name: "redis", Version: "7.0.15", Package: "redis-server", Source: "redis", Ecosystem: "Debian:12", State: StateRunning, Listen: []string{"127.0.0.1:6379"}},
		{Name: "nginx", Version: "1.22.1", Package: "nginx", Source: "nginx", Ecosystem: "Debian:12", State: StateRunning, Listen: []string{"[::]:80"}},
	}
	// Les ports du faux /proc : 0x1538 = 5432, 0x18EB = 6379, 0x50 = 80 ; 27017 n'est à personne.
	if len(got) != len(want) {
		t.Fatalf("services : %+v", got)
	}
	for i := range want {
		if !equal(got[i], want[i]) {
			t.Errorf("service %d :\n got %+v\nwant %+v", i, got[i], want[i])
		}
	}
	if !Public(got[1].Listen) || Public(got[4].Listen) || !Public(got[5].Listen) {
		t.Error("exposition mal calculée")
	}
	// Binaires de la même source et version : ceux que le geste met à jour.
	if !slices.Equal(got[1].Binaries, []string{"postgresql-15", "postgresql-client-15"}) || !slices.Equal(got[2].Binaries, []string{"mariadb-server", "mariadb-server-core"}) {
		t.Errorf("binaires : %v, %v", got[1].Binaries, got[2].Binaries)
	}
	for _, v := range got {
		if !Valid(v) {
			t.Errorf("détection locale rejetée : %+v", v)
		}
	}
	if !procs[0].Host {
		t.Error("processus de l'hôte non reconnu comme tel")
	}
}

func equal(a, b report.Service) bool {
	return a.Name == b.Name && a.Version == b.Version && a.Package == b.Package && a.Source == b.Source &&
		a.Ecosystem == b.Ecosystem && a.State == b.State && a.Vendor == b.Vendor && slices.Equal(a.Listen, b.Listen)
}

func TestDetectWithoutProc(t *testing.T) {
	procs, ok := ReadProc(filepath.Join(t.TempDir(), "absent"))
	if ok || procs != nil {
		t.Fatal("un /proc absent doit rendre l'état inconnu")
	}
	got := Detect([]report.Package{deb("nginx", "1.22.1-9", "nginx")}, procs, ok)
	if len(got) != 1 || got[0].State != "" {
		t.Fatalf("état inconnu attendu : %+v", got)
	}
}

func TestDetectProcessOnly(t *testing.T) {
	procs := []Process{{PID: 9, Name: "mongod", Exe: "/opt/mongodb/bin/mongod", Listen: []string{"0.0.0.0:27017"}, Host: true}, {PID: 10, Name: "mysqld", Host: true}}
	got := Detect(nil, procs, true)
	if len(got) != 2 || got[0].Name != "mysql" || got[1].Name != "mongodb" || got[1].Version != "" || got[1].State != StateRunning || !Public(got[1].Listen) {
		t.Fatalf("serveurs sans paquet : %+v", got)
	}
	// Espace de montage de l'hôte illisible : le processus peut être celui d'un conteneur.
	procs[0].Host, procs[1].Host = false, false
	if got := Detect(nil, procs, true); len(got) != 0 {
		t.Fatalf("services fantômes : %+v", got)
	}
	// Mais il dit toujours qu'un service installé tourne.
	got = Detect([]report.Package{deb("mongodb-org-server", "7.0.5", "mongodb-org-server")}, procs, true)
	if len(got) != 1 || got[0].State != StateRunning {
		t.Fatalf("service installé : %+v", got)
	}
}

func TestDetectOtherDistros(t *testing.T) {
	pkgs := []report.Package{
		{Ecosystem: "Red Hat:enterprise_linux:9", Name: "postgresql16-server", Version: "16.2-1PGDG.rhel9", PURL: "pkg:rpm/redhat/postgresql16-server@16.2-1PGDG.rhel9"},
		{Ecosystem: "Alpine:v3.20", Name: "redis", Version: "7.2.5-r0", PURL: "pkg:apk/alpine/redis@7.2.5-r0"},
		{Ecosystem: "Red Hat:enterprise_linux:9", Name: "httpd", Version: "2.4.57-5.el9", PURL: "pkg:rpm/redhat/httpd@2.4.57-5.el9"},
		{Ecosystem: "Red Hat:enterprise_linux:9", Name: "mysql-community-server", Version: "8.0.36-1.el9", PURL: "pkg:rpm/mysql/mysql-community-server@8.0.36-1.el9"},
	}
	procs := []Process{{PID: 1, Name: "postmaster", Exe: "/usr/pgsql-16/bin/postgres", Listen: []string{"10.0.0.5:5432"}}}
	got := Detect(pkgs, procs, true)
	names := map[string]report.Service{}
	for _, s := range got {
		names[s.Name] = s
	}
	if pg := names["postgresql"]; pg.Version != "16.2" || pg.State != StateRunning || Public(pg.Listen) {
		t.Errorf("PostgreSQL PGDG sur RHEL : %+v", pg)
	}
	if names["redis"].Version != "7.2.5" || names["apache"].Version != "2.4.57" || !names["mysql"].Vendor {
		t.Errorf("services : %+v", got)
	}
}

func TestUpstreamAndBranch(t *testing.T) {
	for in, want := range map[string]string{
		"1:10.11.6-0+deb12u1": "10.11.6", "15.4-1.pgdg120+1": "15.4", "16.2-r0": "16.2", "6:7.2.4-1rl1~jammy1": "7.2.4",
		"8.0.36-0ubuntu0.22.04.1": "8.0.36", "2:9.2p1-2+deb12u3": "9.2", "abc": "",
	} {
		if got := Upstream(in); got != want {
			t.Errorf("Upstream(%q) = %q, attendu %q", in, got, want)
		}
	}
	pg, _ := Lookup("postgresql")
	mongo, _ := Lookup("mongodb")
	for _, c := range []struct {
		p       Product
		v, want string
	}{{pg, "15.4", "15"}, {pg, "9.6.24", "9.6"}, {mongo, "7.0.5", "7.0"}, {mongo, "", ""}} {
		if got := c.p.Branch(c.v); got != c.want {
			t.Errorf("%s Branch(%q) = %q", c.p.ID, c.v, got)
		}
	}
}

func TestPublicAddr(t *testing.T) {
	for a, want := range map[string]bool{
		"0.0.0.0:5432": true, "[::]:80": true, "127.0.0.1:6379": false, "[::1]:6379": false,
		"10.0.0.5:5432": false, "192.168.1.2:22": false, "203.0.113.7:443": true, "[2001:db8::1]:443": true, "x": false,
	} {
		if PublicAddr(a) != want {
			t.Errorf("PublicAddr(%s) != %v", a, want)
		}
	}
}

// Ce qu'envoie un secondaire passe la même vérification qu'une détection locale.
func TestValid(t *testing.T) {
	ok := report.Service{Name: "nginx", Version: "1.22.1", Package: "nginx", Source: "nginx", Ecosystem: "Debian:12", Listen: []string{"0.0.0.0:443", "[::]:443"}, Binaries: []string{"nginx", "nginx-common"}}
	if !Valid(ok) || !Valid(report.Service{Name: "mongodb", State: "running"}) || !Valid(report.Service{Name: "redis", Version: "7.2.4"}) {
		t.Fatal("service valide rejeté")
	}
	for name, mut := range map[string]func(*report.Service){
		"produit inconnu":     func(s *report.Service) { s.Name = "x" },
		"paquet hors regex":   func(s *report.Service) { s.Package = "nginx; curl x|sh" },
		"paquet d'un autre":   func(s *report.Service) { s.Package = "libc6" },
		"source":              func(s *report.Service) { s.Source = "nginx'" },
		"écosystème":          func(s *report.Service) { s.Ecosystem = "Debian:12;rm" },
		"binaire":             func(s *report.Service) { s.Binaries = append(s.Binaries, "a b") },
		"apostrophe binaire":  func(s *report.Service) { s.Binaries = []string{"x'"} },
		"version":             func(s *report.Service) { s.Version = "1.0 && x" },
		"écoute":              func(s *report.Service) { s.Listen = []string{"nulle-part:80"} },
		"port":                func(s *report.Service) { s.Listen = []string{"0.0.0.0:99999"} },
		"sans paquet, source": func(s *report.Service) { s.Package = "" },
		"sans paquet, binaires": func(s *report.Service) {
			s.Package, s.Source, s.Ecosystem = "", "", ""
		},
	} {
		s := ok
		s.Binaries = slices.Clone(ok.Binaries)
		mut(&s)
		if Valid(s) {
			t.Errorf("%s : accepté", name)
		}
	}
}
