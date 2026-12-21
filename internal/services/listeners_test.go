package services

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// listenHost : une fausse racine (son /proc, ses fichiers, ses listes de dpkg).
type listenHost struct {
	*fakeProc

	root string
	bin  string // répertoire réel des exécutables (leur chemin « dans l'hôte »)
}

func newListenHost(t *testing.T) *listenHost {
	t.Helper()
	root := t.TempDir()
	f := &fakeProc{t, filepath.Join(root, "proc")}
	f.write("net/tcp", `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3001 1 0000000000000000 100 0 0 10 0
   1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   112        0 3002 1 0000000000000000 100 0 0 10 0
   2: 0100007F:1538 0100007F:C000 01 00000000:00000000 00:00000000 00000000   112        0 3009 1 0000000000000000 100 0 0 10 0
`)
	f.write("net/udp", `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:007B 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 3003 2 0000000000000000 0
   1: 0100007F:D431 0100007F:0035 01 00000000:00000000 00:00000000 00000000     0        0 3010 2 0000000000000000 0
`)
	f.link("1/ns/mnt", hostNS)
	h := &listenHost{fakeProc: f, root: root, bin: t.TempDir()}
	return h
}

// exe crée l'exécutable path (chemin « dans l'hôte ») et le rend visible sous la racine lue.
func (h *listenHost) exe(name string) string {
	p := filepath.Join(h.bin, name)
	if err := os.WriteFile(p, []byte(name), 0o755); err != nil {
		h.t.Fatal(err)
	}
	inRoot := filepath.Join(h.root, p)
	if err := os.MkdirAll(filepath.Dir(inRoot), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Link(p, inRoot); err != nil {
		h.t.Fatal(err)
	}
	return p
}

// dpkg écrit la liste de fichiers d'un paquet binaire.
func (h *listenHost) dpkg(bin string, files ...string) {
	p := filepath.Join(h.root, "var/lib/dpkg/info", bin+".list")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("/.\n/usr\n"+strings.Join(files, "\n")+"\n"), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *listenHost) sources(t *testing.T, pkgs []report.Package) ([]string, bool) {
	t.Helper()
	ls, ok := ReadListeners(h.root)
	if !ok {
		t.Fatal("faux /proc illisible")
	}
	return ListenSources(ls, filepath.Join(h.root, "var/lib/dpkg/info"), pkgs)
}

var listenPkgs = []report.Package{
	deb("openssh-server", "1:9.2p1-2", "openssh"),
	deb("openssh-client", "1:9.2p1-2", "openssh"),
	deb("postgresql-15", "15.4-1", "postgresql-15"),
	deb("chrony", "4.3-2", "chrony"),
	deb("samba", "2:4.17.12", "samba"),
}

// complete : toutes les sockets ont un programme de l'hôte rattaché à un paquet, ou hors paquet.
func complete(t *testing.T) *listenHost {
	t.Helper()
	h := newListenHost(t)
	sshd, pg, chronyd := h.exe("sshd"), h.exe("postgres"), h.exe("chronyd")
	h.dpkg("openssh-server", sshd)
	h.dpkg("postgresql-15", pg)
	h.dpkg("samba", "/usr/sbin/smbd")
	h.proc("100", "sshd", sshd, hostNS, "3001")
	h.proc("200", "postgres", pg, "mnt:[4026532100]", "3002") // isolé par systemd : même fichier
	h.proc("300", "chronyd", chronyd, hostNS, "3003")         // hors paquet (installé à la main)
	return h
}

func TestListenSourcesComplete(t *testing.T) {
	h := complete(t)
	got, ok := h.sources(t, listenPkgs)
	if !ok || !slices.Equal(got, []string{"openssh", "postgresql-15"}) {
		t.Fatalf("écoute : %v, complète %v", got, ok)
	}
}

func TestListenSourcesUnknown(t *testing.T) {
	cases := map[string]func(h *listenHost){
		// Activation par socket : systemd tient le port 22, sshd ne tourne pas encore.
		"systemd seul": func(h *listenHost) {
			_ = os.Remove(filepath.Join(h.fakeProc.root, "100/fd/3"))
			h.proc("50", "systemd", h.exe("systemd"), hostNS, "3001")
		},
		// Socket du noyau (NFS, WireGuard) : personne ne la tient.
		"socket sans propriétaire": func(h *listenHost) {
			_ = os.Remove(filepath.Join(h.fakeProc.root, "300/fd/3"))
		},
		// Programme remplacé depuis son démarrage, dans un autre espace de montage.
		"exécutable remplacé hors de l'espace de l'hôte": func(h *listenHost) {
			_ = os.Remove(filepath.Join(h.fakeProc.root, "300/exe"))
			h.link("300/exe", filepath.Join(h.bin, "chronyd")+" (deleted)")
			_ = os.Remove(filepath.Join(h.fakeProc.root, "300/ns/mnt"))
			h.link("300/ns/mnt", "mnt:[4026532300]")
		},
		// Paquet qui possède l'exécutable absent de l'inventaire.
		"paquet inconnu": func(h *listenHost) {
			h.dpkg("chrony", filepath.Join(h.bin, "chronyd"))
			h.dpkg("openssh-server", "/usr/sbin/sshd")
			h.dpkg("ssh-fork", filepath.Join(h.bin, "sshd"))
		},
		// Pas de dpkg (Alpine, RHEL) : on ne sait pas à qui sont les programmes.
		"sans dpkg": func(h *listenHost) {
			_ = os.RemoveAll(filepath.Join(h.root, "var/lib/dpkg"))
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			h := complete(t)
			mutate(h)
			if got, ok := h.sources(t, listenPkgs); ok {
				t.Fatalf("écoute dite connue : %v", got)
			}
		})
	}
}

// Un conteneur en réseau hôte écoute avec ses propres programmes : ce ne sont pas les paquets
// de l'hôte. Un systemd qui tient la socket d'un service démarré laisse ce service répondre.
func TestListenSourcesContainerAndActivated(t *testing.T) {
	h := complete(t)
	other := filepath.Join(h.bin, "smbd")
	if err := os.WriteFile(other, []byte("image"), 0o755); err != nil {
		t.Fatal(err)
	}
	h.proc("400", "smbd", other, "mnt:[4026532400]", "3002") // pas le fichier de l'hôte
	h.proc("50", "systemd", h.exe("systemd"), hostNS, "3001")
	got, ok := h.sources(t, listenPkgs)
	if !ok || !slices.Equal(got, []string{"openssh", "postgresql-15"}) {
		t.Fatalf("écoute : %v, complète %v", got, ok)
	}
}

func TestReadListenersUnreadable(t *testing.T) {
	if _, ok := ReadListeners(t.TempDir()); ok {
		t.Fatal("racine sans /proc lue comme complète")
	}
}

// dpkg d'avant la fusion de /usr cite /sbin/sshd pour /usr/sbin/sshd.
func TestDpkgOwnersUsrMerge(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "openssh-server.list"), []byte("/sbin/sshd\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "libc6:amd64.list"), []byte("/usr/lib/x86_64-linux-gnu/libc.so.6\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := dpkgOwners(dir, map[string]bool{"/usr/sbin/sshd": true, "/usr/lib/x86_64-linux-gnu/libc.so.6": true})
	if err != nil || got["/usr/sbin/sshd"] != "openssh-server" || got["/usr/lib/x86_64-linux-gnu/libc.so.6"] != "libc6" {
		t.Fatalf("propriétaires : %v, %v", got, err)
	}
}

// Tomcat tourne sur java, RabbitMQ sur beam.smp : la socket est au paquet de l'unité systemd
// qui a lancé l'interpréteur, et sans unité empaquetée, l'écoute reste inconnue.
func TestListenSourcesInterpreter(t *testing.T) {
	pkgs := append(slices.Clone(listenPkgs), deb("tomcat10", "10.1.40-1", "tomcat10"), deb("openjdk-21-jre-headless", "21.0.8", "openjdk-21"))
	tomcat := func(h *listenHost, cgroup string) {
		_ = os.Remove(filepath.Join(h.fakeProc.root, "300/fd/3"))
		java := h.exe("java")
		h.dpkg("openjdk-21-jre-headless", java)
		h.dpkg("tomcat10", "/lib/systemd/system/tomcat10.service", "/usr/share/tomcat10/bin/catalina.sh") // liste d'avant la fusion de /usr
		h.proc("500", "java", java, hostNS, "3003")
		if cgroup != "" {
			h.write("500/cgroup", cgroup)
		}
	}
	h := complete(t)
	tomcat(h, "0::/system.slice/tomcat10.service\n")
	got, ok := h.sources(t, pkgs)
	if !ok || !slices.Equal(got, []string{"openjdk-21", "openssh", "postgresql-15", "tomcat10"}) {
		t.Fatalf("écoute : %v, complète %v", got, ok)
	}
	for name, cgroup := range map[string]string{
		"sans cgroup":            "",
		"session":                "0::/user.slice/user-1000.slice/session-4.scope\n",
		"unité de l'admin":       "0::/system.slice/appli.service\n", // /etc/systemd/system, hors paquet
		"cgroup v1 seulement":    "4:pids:/system.slice/tomcat10.service\n",
		"unité d'un utilisateur": "0::/user.slice/user-1000.slice/user@1000.service/app.slice/tomcat10.service\n",
	} {
		t.Run(name, func(t *testing.T) {
			h := complete(t)
			tomcat(h, cgroup)
			if got, ok := h.sources(t, pkgs); ok {
				t.Fatalf("écoute dite connue : %v", got)
			}
		})
	}
}

func TestUnitOf(t *testing.T) {
	for cgroup, want := range map[string]string{
		"0::/system.slice/tomcat10.service\n":                                    "/usr/lib/systemd/system/tomcat10.service",
		"0::/system.slice/system-getty.slice/getty@tty1.service\n":               "/usr/lib/systemd/system/getty@.service",
		"0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service\n": "/usr/lib/systemd/user/x.service",
		"12:pids:/system.slice/a.service\n0::/system.slice/b.service\n":          "/usr/lib/systemd/system/b.service",
		"0::/system.slice/docker-0123.scope\n":                                   "",
		"0::/\n":                                                                 "",
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "cgroup"), []byte(cgroup), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := unitOf(dir); got != want {
			t.Errorf("%q : %q, attendu %q", cgroup, got, want)
		}
	}
	if Interpreter("/usr/sbin/sshd") || !Interpreter("/usr/lib/jvm/java-21-openjdk-amd64/bin/java") || !Interpreter("/usr/lib/erlang/erts-15.2/bin/beam.smp") || !Interpreter("/usr/bin/python3.13") {
		t.Error("interpréteurs mal reconnus")
	}
}
