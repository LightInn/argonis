package incus

import (
	"context"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// serveFiles démarre un faux Incus sur un socket Unix et renvoie un client.
func serveFiles(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "u.sock")
	l, err := new(net.ListenConfig).Listen(t.Context(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/1.0/instances/vm1/files", h)
	go func() { _ = http.Serve(l, mux) }()
	t.Cleanup(func() { _ = l.Close() })
	c, err := New(sock, "")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var vm1 = Instance{Name: "vm1", Project: "lab"}

func TestStatFileHeaders(t *testing.T) {
	c := serveFiles(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead || r.URL.Query().Get("project") != "lab" {
			t.Errorf("méthode %s, projet %q", r.Method, r.URL.Query().Get("project"))
		}
		w.Header().Set("X-Incus-modified", "2026-12-01T10:00:00Z")
		w.Header().Set("X-Incus-type", "file")
		w.Header().Set("Content-Length", "120")
	})
	st, err := c.StatFile(context.Background(), vm1, "/etc/passwd")
	if err != nil || st.Size != 120 || st.Type != "file" || !st.ModTime.Equal(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestStatFileWithoutLength(t *testing.T) {
	c := serveFiles(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Incus-type", "directory")
	})
	st, err := c.StatFile(context.Background(), vm1, "/etc")
	if err != nil || st.Size != -1 || st.Type != "directory" || !st.ModTime.IsZero() {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestStatFileNotFound(t *testing.T) {
	c := serveFiles(t, func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	if _, err := c.StatFile(context.Background(), vm1, "/x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestListDir(t *testing.T) {
	c := serveFiles(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"type":"sync","metadata":["b","a"]}`))
	})
	got, err := c.ListDir(context.Background(), vm1, "/etc/cron.d")
	if err != nil || strings.Join(got, ",") != "a,b" {
		t.Fatalf("%v %v", got, err)
	}
}

func TestReadFileMaxTooLarge(t *testing.T) {
	werr := make(chan error, 1)
	c := serveFiles(t, func(w http.ResponseWriter, _ *http.Request) {
		chunk := []byte(strings.Repeat("x", 64<<10))
		var err error
		for i := 0; i < 48 && err == nil; i++ { // 3 Mio
			_, err = w.Write(chunk)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		}
		werr <- err
	})
	if _, err := c.ReadFileMax(context.Background(), vm1, "/var/log/big", 1<<20); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v", err)
	}
	select {
	case err := <-werr:
		if err == nil {
			t.Fatal("le client a lu tout le fichier au lieu de couper à max+1")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("le serveur n'a pas vu la connexion se fermer")
	}
}

func TestReadFileMaxSmall(t *testing.T) {
	c := serveFiles(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	b, err := c.ReadFileMax(context.Background(), vm1, "/f", 1<<20)
	if err != nil || string(b) != "ok\n" {
		t.Fatalf("%q %v", b, err)
	}
}

// CopyFileMax écrit au fil de l'eau (le journal d'une VM va sur disque, pas en mémoire) et
// coupe la connexion au-delà de la limite.
func TestCopyFileMax(t *testing.T) {
	c := serveFiles(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("path") == "/gros" {
			_, _ = w.Write([]byte(strings.Repeat("x", 2<<20)))
			return
		}
		_, _ = w.Write([]byte("journal"))
	})
	var b strings.Builder
	n, err := c.CopyFileMax(context.Background(), vm1, "/f", &b, 1<<20)
	if err != nil || n != 7 || b.String() != "journal" {
		t.Fatalf("%d %q %v", n, b.String(), err)
	}
	b.Reset()
	if _, err := c.CopyFileMax(context.Background(), vm1, "/gros", &b, 1<<20); !errors.Is(err, ErrTooLarge) || b.Len() > 1<<20+1 {
		t.Fatalf("trop gros : %v (%d octets écrits)", err, b.Len())
	}
}
