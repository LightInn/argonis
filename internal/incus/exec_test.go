package incus

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeExecd : un faux Incus qui lance une commande comme le démon en mode non interactif. POST
// exec rend une opération et le secret de chacun de ses websockets (0, 1, 2, control) ; la
// sortie passe par ces websockets, la fin de chaque flux par un message texte vide.
type fakeExecd struct {
	mu       sync.Mutex
	post     map[string]any
	ret      int
	stdout   string
	stderr   string
	endless  bool // une sortie sans fin : seul SIGKILL l'arrête
	silent   bool // une commande qui ne rend jamais la main
	control  []string
	sent     int64 // octets envoyés sur stdout
	killed   chan struct{}
	killOnce sync.Once
}

// serverFrame : une trame du serveur, jamais masquée.
func serverFrame(fin bool, op byte, p []byte) []byte {
	b := op
	if fin {
		b |= 0x80
	}
	f := []byte{b}
	switch {
	case len(p) < 126:
		f = append(f, byte(len(p)))
	case len(p) <= 0xffff:
		f = append(f, 126)
		f = binary.BigEndian.AppendUint16(f, uint16(len(p)))
	default:
		f = append(f, 127)
		f = binary.BigEndian.AppendUint64(f, uint64(len(p)))
	}
	return append(f, p...)
}

// clientFrame lit une trame du client, masquée.
func clientFrame(r *bufio.Reader) (byte, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, nil, err
		}
		n = int(binary.BigEndian.Uint16(b[:]))
	case 127:
		return 0, nil, errors.New("trop long")
	}
	var mask [4]byte
	if h[1]&0x80 == 0 {
		return 0, nil, errors.New("trame du client non masquée")
	}
	if _, err := io.ReadFull(r, mask[:]); err != nil {
		return 0, nil, err
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return 0, nil, err
	}
	for i := range p {
		p[i] ^= mask[i%4]
	}
	return h[0] & 0x0f, p, nil
}

func (f *fakeExecd) kill() { f.killOnce.Do(func() { close(f.killed) }) }

func (f *fakeExecd) websocket(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	if r.Header.Get("Upgrade") != "websocket" {
		t.Errorf("websocket attendu : %v", r.Header)
	}
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		t.Error(err)
		return
	}
	defer func() { _ = conn.Close() }()
	_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + wsAccept(r.Header.Get("Sec-WebSocket-Key")) + "\r\n\r\n")
	_ = rw.Flush()
	switch r.URL.Query().Get("secret") {
	case "sc": // contrôle : un signal, la fermeture ou sa perte tue la commande (comme Incus)
		for {
			op, p, err := clientFrame(rw.Reader)
			if err != nil {
				f.kill()
				return
			}
			f.mu.Lock()
			f.control = append(f.control, string(p))
			f.mu.Unlock()
			if op == wsClose || strings.Contains(string(p), `"signal":9`) {
				f.kill()
			}
		}
	case "s0": // entrée : la barrière du client
		if op, p, err := clientFrame(rw.Reader); err != nil || op != wsText || len(p) != 0 {
			t.Errorf("barrière sur l'entrée attendue : %d %q %v", op, p, err)
		}
		<-f.killed
	case "s1":
		f.stdoutWS(conn)
	case "s2":
		_, _ = conn.Write(serverFrame(true, wsBinary, []byte(f.stderr)))
		_, _ = conn.Write(serverFrame(true, wsText, nil))
	}
}

func (f *fakeExecd) stdoutWS(conn net.Conn) {
	switch {
	case f.silent:
		select {
		case <-f.killed:
		case <-time.After(10 * time.Second):
		}
	case f.endless:
		chunk := serverFrame(true, wsBinary, make([]byte, 32<<10))
		for range 1 << 12 { // 128 Mio au plus : le test ne tourne jamais sans fin
			select {
			case <-f.killed:
				return
			default:
			}
			if _, err := conn.Write(chunk); err != nil {
				return
			}
			f.mu.Lock()
			f.sent += int64(len(chunk))
			f.mu.Unlock()
		}
	default: // en deux fragments, un ping entre eux, puis la barrière
		half := len(f.stdout) / 2
		_, _ = conn.Write(serverFrame(false, wsBinary, []byte(f.stdout[:half])))
		_, _ = conn.Write(serverFrame(true, wsPing, []byte("keepalive")))
		_, _ = conn.Write(serverFrame(true, wsCont, []byte(f.stdout[half:])))
		_, _ = conn.Write(serverFrame(true, wsText, nil))
	}
}

func (f *fakeExecd) client(t *testing.T) *Client {
	t.Helper()
	f.killed = make(chan struct{})
	sock := filepath.Join(t.TempDir(), "u.sock")
	l, err := new(net.ListenConfig).Listen(t.Context(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /1.0/instances/vm1/exec", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || r.URL.Query().Get("project") != "lab" {
			t.Errorf("exec : %v %q", err, r.URL.RawQuery)
		}
		f.mu.Lock()
		f.post = req
		f.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"type":"async","operation":"/1.0/operations/42","metadata":{"id":"42","metadata":{"fds":{"0":"s0","1":"s1","2":"s2","control":"sc"}}}}`))
	})
	mux.HandleFunc("GET /1.0/operations/42/websocket", func(w http.ResponseWriter, r *http.Request) { f.websocket(t, w, r) })
	mux.HandleFunc("GET /1.0/operations/42/wait", func(w http.ResponseWriter, _ *http.Request) {
		b, _ := json.Marshal(map[string]any{"metadata": map[string]any{"status": "Success", "metadata": map[string]any{"return": f.ret}}})
		_, _ = w.Write(b)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = l.Close() })
	c, err := New(sock, "")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestExecOutput(t *testing.T) {
	ctx := context.Background()
	table := strings.Repeat("  sl  local_address\n", 20)
	f := &fakeExecd{stdout: table}
	c := f.client(t)
	b, err := c.ExecOutput(ctx, vm1, []string{"cat", "/proc/net/tcp"}, 1<<10)
	if err != nil || string(b) != table {
		t.Fatalf("sortie : %q %v", b, err)
	}
	if f.post["record-output"] != false || f.post["wait-for-websocket"] != true || f.post["interactive"] != false {
		t.Errorf("rien ne doit s'écrire sur l'hôte : %v", f.post)
	}
	if cmd, _ := f.post["command"].([]any); len(cmd) != 2 || cmd[1] != "/proc/net/tcp" {
		t.Errorf("commande : %v", f.post["command"])
	}

	f = &fakeExecd{ret: 1, stderr: "cat: /proc/net/tcp6: No such file or directory\n"}
	if _, err := f.client(t).ExecOutput(ctx, vm1, []string{"cat", "/proc/net/tcp6"}, 1<<10); !errors.Is(err, ErrNotFound) {
		t.Errorf("absent : %v", err)
	}
	f = &fakeExecd{ret: 1, stderr: "permission refusée"}
	if _, err := f.client(t).ExecOutput(ctx, vm1, []string{"cat", "/x"}, 1<<10); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("échec : %v", err)
	}
}

// Un invité compromis remplace cat par une sortie sans fin : la lecture s'arrête à la limite,
// la commande reçoit SIGKILL, et rien n'a été écrit ailleurs qu'en mémoire, à la limite près.
func TestExecOutputEndless(t *testing.T) {
	f := &fakeExecd{endless: true}
	c := f.client(t)
	start := time.Now()
	_, err := c.ExecOutput(context.Background(), vm1, []string{"cat", "/proc/net/tcp"}, 1<<20)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("sortie sans fin : %v", err)
	}
	select {
	case <-f.killed:
	case <-time.After(5 * time.Second):
		t.Fatal("la commande n'a pas été tuée")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.control) == 0 || f.control[0] != `{"command":"signal","signal":9}` {
		t.Errorf("SIGKILL attendu sur le contrôle : %q", f.control)
	}
	if time.Since(start) > 5*time.Second || f.sent > 64<<20 {
		t.Errorf("arrêt tardif : %s, %d octets envoyés", time.Since(start), f.sent)
	}
}

// Une commande qui ne rend jamais la main est tuée à l'échéance.
func TestExecOutputDeadline(t *testing.T) {
	f := &fakeExecd{silent: true}
	c := f.client(t)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := c.ExecOutput(ctx, vm1, []string{"cat", "/proc/net/tcp"}, 1<<20); err == nil {
		t.Fatal("une commande muette doit échouer à l'échéance")
	}
	select {
	case <-f.killed:
	case <-time.After(5 * time.Second):
		t.Fatal("la commande n'a pas été tuée à l'échéance")
	}
}

// Une trame d'un code réservé n'est pas sautée : le flux est invalide.
func TestWSReservedOpcode(t *testing.T) {
	frames := append(serverFrame(true, 0x3, make([]byte, 10)), serverFrame(true, wsBinary, []byte("x"))...)
	w := &wsConn{br: bufio.NewReader(bytes.NewReader(frames))}
	if _, err := io.ReadAll(w); !errors.Is(err, errWSFrame) {
		t.Fatalf("code réservé : %v", err)
	}
}
