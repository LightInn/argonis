package services

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

func product(t *testing.T, id string) Product {
	t.Helper()
	p, ok := Lookup(id)
	if !ok {
		t.Fatal(id)
	}
	return p
}

func TestPathVersion(t *testing.T) {
	cases := []struct{ id, exe, want string }{
		{"mongodb", "/opt/mongodb-linux-x86_64-ubuntu2204-7.0.5/bin/mongod", "7.0.5"},
		{"nginx", "/usr/local/nginx-1.25.3/sbin/nginx", "1.25.3"},
		{"redis", "/opt/redis-7.2.4/bin/redis-server", "7.2.4"},
		{"redis", "/opt/redis/7.2.4/bin/redis-server", ""}, // le dossier « 7.2.4 » ne nomme pas le produit
		{"redis", "/opt/redis-server-v7.2.4 (deleted)", "7.2.4"},
		{"postgresql", "/opt/postgresql-16.2/bin/postgres", "16.2"},
		{"redis", "/opt/redis-7.0/bin/redis-server", ""},          // « 7.0 » vaudrait 7.0.0 : toute la branche
		{"postgresql", "/usr/lib/postgresql/16/bin/postgres", ""}, // la branche seule
		{"mongodb", "/opt/app-2.1.0/mongodb/bin/mongod", ""},      // version d'autre chose
		{"mongodb", "bin/mongod-7.0.5", ""},                       // chemin relatif : illisible
	}
	for _, c := range cases {
		if got := pathVersion(product(t, c.id), c.exe); got != c.want {
			t.Errorf("%s : %q, attendu %q", c.exe, got, c.want)
		}
	}
}

// Le binaire est lu par blocs : une marque à cheval sur deux blocs est trouvée.
func TestBinaryVersion(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pad := bytes.Repeat([]byte{0x7f}, 1<<20-6)
	nginx := write("nginx", append(append(pad, []byte("nginx/1.25.3\x00x")...), pad...))
	pg := write("postgres", []byte("\x00PostgreSQL 16.2 on x86_64-pc-linux-gnu, compiled by gcc\x00"))
	maria := write("mariadbd", []byte("\x0010.11.6-MariaDB\x00"))
	redis := write("redis-server", []byte("\x007.2.4\x00redis_version:%s\x00"))
	if v, from := ExeVersion(product(t, "nginx"), "/usr/sbin/nginx", nginx); v != "1.25.3" || from != FromBinary {
		t.Errorf("nginx : %q %q", v, from)
	}
	if v := binaryVersion(product(t, "postgresql"), pg); v != "16.2" {
		t.Errorf("postgres : %q", v)
	}
	if v := binaryVersion(product(t, "mariadb"), maria); v != "10.11.6" {
		t.Errorf("mariadb : %q", v)
	}
	// Redis n'écrit sa version que seule : rien de sûr à lire.
	if v, from := ExeVersion(product(t, "redis"), "/usr/local/bin/redis-server", redis); v != "" || from != "" {
		t.Errorf("redis : %q %q", v, from)
	}
	// Le chemin l'emporte sur le binaire.
	if v, from := ExeVersion(product(t, "nginx"), "/opt/nginx-1.24.0/sbin/nginx", nginx); v != "1.24.0" || from != FromPath {
		t.Errorf("chemin : %q %q", v, from)
	}
	if v := binaryVersion(product(t, "nginx"), filepath.Join(dir, "absent")); v != "" {
		t.Error(v)
	}
}

// Un serveur sans paquet reçoit la version de son binaire, et son chemin.
func TestDetectProcessVersion(t *testing.T) {
	procs := []Process{{PID: 9, Name: "mongod", Exe: "/opt/mongodb-linux-x86_64-7.0.5/bin/mongod", Host: true}, {PID: 10, Name: "redis-server", Exe: "/usr/local/bin/redis-server", Host: true}}
	got := Detect(nil, procs, true)
	if len(got) != 2 || got[0].Name != "mongodb" || got[0].Version != "7.0.5" || got[0].VersionFrom != FromPath || got[0].Exe != procs[0].Exe {
		t.Fatalf("MongoDB : %+v", got)
	}
	if got[1].Version != "" || got[1].VersionFrom != "" || got[1].Exe != "/usr/local/bin/redis-server" {
		t.Errorf("Redis : %+v", got[1])
	}
	for _, s := range got {
		if !Valid(s) {
			t.Errorf("détection locale rejetée : %+v", s)
		}
	}
	procs[1].Exe = "/opt/x y/redis-server"
	if got := Detect(nil, procs, true); got[1].Exe != "" {
		t.Errorf("chemin étrange gardé : %q", got[1].Exe)
	}
}

// k3s : le module principal du binaire est « (devel) » ; la version n'est écrite que dans
// l'option d'édition de liens gardée par Go (relevé sur /bin/k3s de rancher/k3s:v1.33.1-k3s1,
// vers 125 Mo). Le processus tourne sous le nom du lien k3s-server ou k3s-agent.
func TestK3sVersion(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "k3s")
	pad := bytes.Repeat([]byte{0x7f}, 3<<20)
	mark := "build\t-ldflags=\"-X github.com/k3s-io/k3s/pkg/version.Version=v1.33.1+k3s1 -X github.com/k3s-io/k3s/pkg/version.GitCommit=99d91538\"\n"
	if err := os.WriteFile(bin, append(append(pad, []byte(mark)...), pad...), 0o600); err != nil {
		t.Fatal(err)
	}
	exe := "/var/lib/rancher/k3s/data/0a1b2c3d/bin/k3s"
	got := Detect(nil, []Process{{PID: 812, Name: "k3s-agent", Exe: exe, Open: bin, Host: true, Listen: []string{"127.0.0.1:10248"}}}, true)
	if len(got) != 1 || got[0].Name != IDK3s || got[0].Version != "1.33.1+k3s1" || got[0].VersionFrom != FromBinary || got[0].State != StateRunning {
		t.Fatalf("k3s : %+v", got)
	}
	if p, _ := Lookup(IDK3s); p.Branch(got[0].Version) != "1.33" || p.EOL != "kubernetes" || p.Category != CatKube {
		t.Errorf("produit : %+v", p)
	}
	if !Valid(got[0]) {
		t.Errorf("détection locale rejetée : %+v", got[0])
	}
	// La révision n'est admise que pour k3s, et sous sa forme.
	for _, v := range []string{"1.33.1+k3s1; rm", "1.33+k3s1", "1.33.1+rke2r1"} {
		if s := got[0]; func() bool { s.Version = v; return Valid(s) }() {
			t.Errorf("%q accepté", v)
		}
	}
	if Valid(report.Service{Name: "nginx", Version: "1.25.3+k3s1", Exe: "/usr/sbin/nginx", VersionFrom: FromBinary}) {
		t.Error("révision k3s acceptée pour nginx")
	}
}
