package intrusion

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Un utilisateur sans privilège peut poser une FIFO à la place d'un fichier lu : l'ouverture
// bloquerait pour toujours et figerait tous les contrôles.
func TestLocalReaderDoesNotBlockOnFIFO(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "home/a/.ssh"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "home/a/.ssh/authorized_keys"), 0o600); err != nil {
		t.Skip("mkfifo impossible :", err)
	}
	r := LocalReader{Root: root}
	done := make(chan error, 2)
	go func() { _, err := r.Read(context.Background(), "/home/a/.ssh/authorized_keys", 10); done <- err }()
	go func() { _, err := r.Tail(context.Background(), "/home/a/.ssh/authorized_keys", 10); done <- err }()
	for i := 0; i < 2; i++ {
		select {
		case err := <-done:
			if !errors.Is(err, ErrNotRegular) {
				t.Fatalf("err = %v, attendu ErrNotRegular", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("la lecture d'une FIFO bloque")
		}
	}
}
