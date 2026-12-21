package services

import (
	"os"
	"path/filepath"
	"testing"
)

// Le /proc d'un conteneur lu depuis l'hôte (/proc/<pid>/root/proc) n'a pas de net lisible
// (lien vers self/net, et self n'y existe pas pour le collecteur) : ses ports se lisent dans
// celui de son init.
func TestReadProcContainerNet(t *testing.T) {
	f := newFakeProc(t)
	if err := os.MkdirAll(filepath.Join(f.root, "1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(f.root, "net"), filepath.Join(f.root, "1", "net")); err != nil {
		t.Fatal(err)
	}
	f.proc("200", "redis-server", "/usr/bin/redis-server", hostNS, "1002")
	procs, ok := ReadProc(f.root)
	if !ok || len(procs) != 1 || len(procs[0].Listen) != 1 || procs[0].Listen[0] != "127.0.0.1:6379" {
		t.Fatalf("processus du conteneur : %+v %v", procs, ok)
	}
}
