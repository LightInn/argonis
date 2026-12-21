package incus

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
)

// fakeExecd : un faux Incus qui lance une commande (sortie enregistrée), comme le démon : POST
// exec rend une opération, son attente rend les fichiers de sortie, qui se lisent puis se suppriment.
type fakeExecd struct {
	mu       sync.Mutex
	ret      int
	stdout   string
	stderr   string
	cmd      []string
	deleted  []string
	waitedOK bool
}

func (f *fakeExecd) client(t *testing.T) *Client {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "u.sock")
	l, err := new(net.ListenConfig).Listen(t.Context(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	const out = "/1.0/instances/vm1/logs/exec-output/exec_42."
	mux := http.NewServeMux()
	mux.HandleFunc("POST /1.0/instances/vm1/exec", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Command      []string `json:"command"`
			RecordOutput bool     `json:"record-output"`
			Wait         bool     `json:"wait-for-websocket"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !req.RecordOutput || req.Wait || r.URL.Query().Get("project") != "lab" {
			t.Errorf("exec : %+v %v %q", req, err, r.URL.RawQuery)
		}
		f.mu.Lock()
		f.cmd = req.Command
		f.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"type":"async","operation":"/1.0/operations/42"}`))
	})
	mux.HandleFunc("GET /1.0/operations/42/wait", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		f.waitedOK = true
		ret := f.ret
		f.mu.Unlock()
		b, _ := json.Marshal(map[string]any{"metadata": map[string]any{
			"status":   "Success",
			"metadata": map[string]any{"return": ret, "output": map[string]string{"1": out + "stdout", "2": out + "stderr"}},
		}})
		_, _ = w.Write(b)
	})
	mux.HandleFunc("/1.0/instances/vm1/logs/exec-output/", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Method == http.MethodDelete {
			f.deleted = append(f.deleted, r.URL.Path)
			return
		}
		if filepath.Ext(r.URL.Path) == ".stdout" {
			_, _ = w.Write([]byte(f.stdout))
		} else {
			_, _ = w.Write([]byte(f.stderr))
		}
	})
	go func() { _ = http.Serve(l, mux) }()
	t.Cleanup(func() { _ = l.Close() })
	c, err := New(sock, "")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestExecOutput(t *testing.T) {
	ctx := context.Background()
	f := &fakeExecd{stdout: "  sl  local_address\n"}
	c := f.client(t)
	b, err := c.ExecOutput(ctx, vm1, []string{"cat", "/proc/net/tcp"}, 1<<10)
	if err != nil || string(b) != f.stdout || len(f.cmd) != 2 || f.cmd[1] != "/proc/net/tcp" {
		t.Fatalf("sortie : %q %v %v", b, err, f.cmd)
	}
	if len(f.deleted) != 2 {
		t.Errorf("les deux fichiers de sortie sont supprimés : %v", f.deleted)
	}
	if _, err := c.ExecOutput(ctx, vm1, []string{"cat", "/proc/net/tcp"}, 4); !errors.Is(err, ErrTooLarge) {
		t.Errorf("trop gros : %v", err)
	}
	f.ret, f.stderr = 1, "cat: /proc/net/tcp6: No such file or directory\n"
	if _, err := c.ExecOutput(ctx, vm1, []string{"cat", "/proc/net/tcp6"}, 1<<10); !errors.Is(err, ErrNotFound) {
		t.Errorf("absent : %v", err)
	}
	f.stderr = "permission refusée"
	if _, err := c.ExecOutput(ctx, vm1, []string{"cat", "/x"}, 1<<10); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("échec : %v", err)
	}
}
