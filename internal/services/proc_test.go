package services

import (
	"os"
	"path/filepath"
	"testing"
)

// Espaces de PID de l'hôte et d'un conteneur.
const (
	hostPID  = "pid:[4026531836]"
	otherPID = "pid:[4026532501]"
)

// TestReadProcHardened : un service durci par systemd (ProtectSystem, PrivateTmp) a son propre
// espace de montage, mais partage l'espace de PID de l'hôte et tourne depuis un fichier de
// l'hôte. C'est un service de l'hôte, pas un conteneur ; un vrai conteneur reste écarté.
func TestReadProcHardened(t *testing.T) {
	h := newListenHost(t)
	h.link("1/ns/pid", hostPID)
	pid := func(p, ns string) { h.link(p+"/ns/pid", ns) }

	// redis-server de Debian (ProtectSystem=strict) : écoute 0.0.0.0:22 dans ce faux /proc.
	h.proc("200", "redis-server", h.exe("redis-server"), "mnt:[4026532200]", "3001")
	pid("200", hostPID)
	// mariadbd durci, mis à jour sans redémarrage : son exécutable est remplacé, son cgroup
	// dit l'unité systemd.
	h.proc("210", "mariadbd", filepath.Join(h.bin, "mariadbd")+" (deleted)", "mnt:[4026532210]")
	pid("210", hostPID)
	h.write("210/cgroup", "0::/system.slice/mariadb.service\n")

	// Conteneur : son espace de PID, même si le fichier est celui de l'hôte (montage lié).
	h.proc("300", "mongod", h.exe("mongod"), "mnt:[4026532300]", "3002")
	pid("300", otherPID)
	// Conteneur lancé avec --pid=host : son exécutable est dans l'image, pas sur l'hôte.
	image := filepath.Join(t.TempDir(), "postgres")
	if err := os.WriteFile(image, []byte("postgres de l'image"), 0o755); err != nil {
		t.Fatal(err)
	}
	h.proc("310", "postgres", image, "mnt:[4026532310]")
	pid("310", hostPID)
	// Processus zombie : il ne tourne plus.
	h.proc("400", "memcached", h.exe("memcached"), hostNS)
	h.write("400/stat", "400 (memcached) Z 1 400 400 0 -1 4194372 0 0 0 0\n")

	procs, ok := ReadProc(filepath.Join(h.root, "proc"))
	if !ok {
		t.Fatal("faux /proc illisible")
	}
	got := map[string]Process{}
	for _, p := range procs {
		got[p.Name] = p
	}
	if r, found := got["redis-server"]; !found || !r.Host || len(r.Listen) != 1 || r.Listen[0] != "0.0.0.0:22" {
		t.Errorf("Redis durci par systemd : %+v (présent %v)", r, found)
	}
	if m, found := got["mariadbd"]; !found || !m.Host {
		t.Errorf("MariaDB durcie, exécutable remplacé : %+v (présent %v)", m, found)
	}
	for _, name := range []string{"mongod", "postgres", "memcached"} {
		if p, found := got[name]; found {
			t.Errorf("%s ne tourne pas sur l'hôte : %+v", name, p)
		}
	}
}

// TestReadProcUnknownOrigin : un autre espace de montage, sans rien pour trancher (espace de
// PID illisible, exécutable remplacé, pas d'unité) : le processus reste compté, sans être dit
// de l'hôte. On ne conclut pas « arrêté » sur ce qu'on n'a pas pu lire.
func TestReadProcUnknownOrigin(t *testing.T) {
	h := newListenHost(t)
	h.proc("200", "redis-server", filepath.Join(h.bin, "redis-server")+" (deleted)", "mnt:[4026532200]", "3001")
	procs, ok := ReadProc(filepath.Join(h.root, "proc"))
	if !ok || len(procs) != 1 || procs[0].Host || len(procs[0].Listen) != 1 {
		t.Fatalf("origine inconnue : %+v", procs)
	}
}
