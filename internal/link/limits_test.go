package link

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/deploy/systemd"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// L'enregistrement est public : il ne lit que quelques kilo-octets.
func TestJoinBodyBounded(t *testing.T) {
	p := startPrimary(t)
	c := newSecondary(t, p, "vps2")
	body := `{"name":"` + strings.Repeat("a", 1<<20) + `","public_key":"x","secret":"x"}`
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, p.url+"/v1/join", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("un enregistrement de 1 Mo doit être refusé pour sa taille, got %d", resp.StatusCode)
	}
}

// countingReader compte les octets lus par le serveur.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// Une machine inconnue est refusée sans que son corps soit lu (64 Mo par requête sinon).
func TestUnknownNodeBodyNotRead(t *testing.T) {
	srv := &Server{Store: storetest.Open(t)}
	body := &countingReader{r: bytes.NewReader(make([]byte, 8<<20))}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/report", body)
	req.Header.Set(HeaderNode, "inconnue")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("machine inconnue : got %d", rec.Code)
	}
	if body.n != 0 {
		t.Fatalf("%d octets lus pour une machine inconnue", body.n)
	}
}

// joined enregistre un secondaire et renvoie son client.
func joined(t *testing.T, p primary, name string) *Client {
	t.Helper()
	ctx := context.Background()
	secret, _, err := p.st.CreateJoinToken(ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c := newSecondary(t, p, name)
	if err := c.Join(ctx, secret, "test"); err != nil {
		t.Fatal(err)
	}
	return c
}

// post envoie une requête signée brute et renvoie son statut.
func post(t *testing.T, p primary, c *Client, path string, body []byte, gz bool) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, p.url+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Now().Unix()
	if gz {
		req.Header.Set("Content-Encoding", "gzip")
	}
	req.Header.Set(HeaderNode, c.Node)
	req.Header.Set(HeaderTime, strconv.FormatInt(ts, 10))
	req.Header.Set(HeaderSignature, Sign(c.Key, http.MethodPost, path, c.Node, ts, body))
	resp, err := c.HTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// Hors inventaire, une requête signée tient en 1 Mo.
func TestSignedSmallRoutesBounded(t *testing.T) {
	p := startPrimary(t)
	c := joined(t, p, "vps2")
	body := []byte(`{"error":"` + strings.Repeat("a", 2<<20) + `"}`)
	if code := post(t, p, c, "/v1/status", body, false); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("statut de 2 Mo : got %d", code)
	}
}

// Le message d'échec d'un secondaire est coupé avant d'entrer dans le journal.
func TestStatusLogClipped(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	p := startPrimary(t)
	c := joined(t, p, "vps2")
	body := []byte(`{"error":"` + strings.Repeat("a", 100<<10) + `"}`)
	if code := post(t, p, c, "/v1/status", body, false); code != http.StatusOK {
		t.Fatalf("statut : got %d", code)
	}
	sc := bufio.NewScanner(&logs)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		if len(sc.Text()) > 2000 {
			t.Fatalf("ligne de journal de %d octets", len(sc.Text()))
		}
	}
}

// Un inventaire compressé ne se décompresse pas au-delà de maxUncompressed.
func TestGzipBombRefused(t *testing.T) {
	p := startPrimary(t)
	c := joined(t, p, "vps2")
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	chunk := bytes.Repeat([]byte(" "), 1<<20)
	for range maxUncompressed>>20 + 1 {
		_, _ = zw.Write(chunk)
	}
	_ = zw.Close()
	if code := post(t, p, c, "/v1/report", buf.Bytes(), true); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("bombe gzip : got %d", code)
	}
}

// Le plus gros inventaire accepté, décodé, tient dans la mémoire permise au processus web
// (qui sert aussi le dashboard et l'API) : sinon un secondaire le ferait tuer par le noyau.
func TestReportFitsWebMemory(t *testing.T) {
	unit, err := systemd.Files.ReadFile("argonis-web.service")
	if err != nil {
		t.Fatal(err)
	}
	var limit int64
	for line := range strings.Lines(string(unit)) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "MemoryMax="); ok {
			n, _ := strconv.ParseInt(strings.TrimRight(v, "MG"), 10, 64)
			limit = n << 20
			if strings.HasSuffix(v, "G") {
				limit = n << 30
			}
		}
	}
	if limit == 0 {
		t.Fatal("MemoryMax absent de argonis-web.service")
	}
	// Corps lus en même temps + texte décompressé + structures décodées (deux fois le texte),
	// un seul décodage à la fois.
	if need := int64(reportSlots*maxCompressed + 3*maxUncompressed); need > limit/2 {
		t.Fatalf("un inventaire maximal demande %d Mo, plus de la moitié de MemoryMax (%d Mo)", need>>20, limit>>20)
	}
}

// register enregistre une machine directement en base et renvoie sa clé.
func register(t *testing.T, st *store.Store, name string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret, _, err := st.CreateJoinToken(t.Context(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.JoinNode(t.Context(), secret, name, PublicKeyString(priv), "test"); err != nil {
		t.Fatal(err)
	}
}

// hold commence l'envoi d'un inventaire dont le corps n'arrive jamais, jusqu'à la fin du test.
func hold(t *testing.T, srv *Server, h http.Handler, node string) {
	t.Helper()
	pr, pw := io.Pipe()
	t.Cleanup(func() { _ = pw.Close() })
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/report", pr)
	req.Header.Set(HeaderNode, node)
	go h.ServeHTTP(httptest.NewRecorder(), req)
	for range 200 {
		srv.sendingMu.Lock()
		on := srv.sending[node]
		srv.sendingMu.Unlock()
		if on {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("l'envoi de %s n'a pas commencé", node)
}

// Les inventaires sont lus avant de pouvoir vérifier leur signature : un nom de machine
// connu (il n'est pas secret) ne permet ni d'en lire plusieurs pour elle, ni plus de
// reportSlots en tout. L'envoi en trop est refusé sans que son corps soit lu.
func TestReportReadsBounded(t *testing.T) {
	st := storetest.Open(t)
	srv := &Server{Store: st, ReportWait: 50 * time.Millisecond}
	h := srv.Handler()
	for _, n := range []string{"vps1", "vps2", "vps3"} {
		register(t, st, n)
	}
	send := func(node string) (int, int) {
		body := &countingReader{r: bytes.NewReader(make([]byte, 8<<20))}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/report", body)
		req.Header.Set(HeaderNode, node)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, body.n
	}
	hold(t, srv, h, "vps1")
	if code, n := send("vps1"); code != http.StatusTooManyRequests || n != 0 {
		t.Fatalf("second envoi de la même machine : %d, %d octets lus", code, n)
	}
	hold(t, srv, h, "vps2")
	if code, n := send("vps3"); code != http.StatusTooManyRequests || n != 0 {
		t.Fatalf("envoi au-delà des places : %d, %d octets lus", code, n)
	}
}
