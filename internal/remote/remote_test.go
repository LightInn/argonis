package remote

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

type env struct {
	t   *testing.T
	st  *store.Store
	srv *httptest.Server
}

func setup(t *testing.T) *env {
	t.Helper()
	st := storetest.Open(t)
	srv := httptest.NewServer((&Server{Store: st, Instance: "vps1", Version: "test"}).Handler())
	t.Cleanup(srv.Close)
	return &env{t: t, st: st, srv: srv}
}

func (e *env) call(method, path, token string, body any) (int, map[string]any) {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequestWithContext(e.t.Context(), method, e.srv.URL+path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// login joue le rôle de l'application : défi age, déchiffrement, session.
func (e *env) login(deviceID string, id age.Identity) (int, map[string]any) {
	code, ch := e.call("POST", "/api/v1/session/challenge", "", map[string]string{"device_id": deviceID})
	if code != 200 {
		return code, ch
	}
	ct, _ := base64.StdEncoding.DecodeString(ch["ciphertext"].(string))
	r, err := age.Decrypt(bytes.NewReader(ct), id)
	if err != nil {
		e.t.Fatal(err)
	}
	secret, _ := io.ReadAll(r)
	return e.call("POST", "/api/v1/session", "", map[string]string{
		"device_id": deviceID, "challenge_id": ch["challenge_id"].(string), "response": base64.StdEncoding.EncodeToString(secret),
	})
}

func TestVerificationCodeFormula(t *testing.T) {
	h := sha256.Sum256([]byte("argonis-pair-v1\nCODE\nage1pq1xyz"))
	n := binary.BigEndian.Uint64(h[:8]) % 1_000_000
	if got, want := store.VerificationCode("CODE", "age1pq1xyz"), fmt.Sprintf("%03d %03d", n/1000, n%1000); got != want {
		t.Fatalf("%s != %s", got, want)
	}
}

func TestPairingFlow(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	rcpt := id.Recipient().String()
	if !strings.HasPrefix(rcpt, "age1pq1") {
		t.Fatalf("clé inattendue %s", rcpt)
	}

	// Code faux.
	if code, out := e.call("POST", "/api/v1/pair", "", map[string]string{"code": "faux", "device_name": "PC", "recipient": rcpt}); code != 403 || out["code"] != CodeInvalidCode {
		t.Fatalf("code faux: %d %v", code, out)
	}
	pc, _, err := e.st.CreatePairCode(ctx)
	if err != nil {
		t.Fatal(err)
	}
	code, out := e.call("POST", "/api/v1/pair", "", map[string]string{"code": pc, "device_name": "PC de Breval", "recipient": rcpt})
	if code != 200 || out["status"] != "pending" || out["verification"] != store.VerificationCode(pc, rcpt) {
		t.Fatalf("appairage: %d %v", code, out)
	}
	devID := out["device_id"].(string)
	// Usage unique.
	if code, _ := e.call("POST", "/api/v1/pair", "", map[string]string{"code": pc, "device_name": "Autre", "recipient": rcpt}); code != 403 {
		t.Fatal("code réutilisé")
	}
	// En attente : pas de défi.
	if code, out := e.call("POST", "/api/v1/session/challenge", "", map[string]string{"device_id": devID}); code != 403 || out["code"] != CodePending {
		t.Fatalf("défi avant confirmation: %d %v", code, out)
	}
	if code, out := e.call("GET", "/api/v1/summary", "", nil); code != 401 || out["code"] != CodeUnauthorized {
		t.Fatalf("lecture sans session: %d %v", code, out)
	}

	// L'humain confirme dans le dashboard.
	if err := e.st.SetDeviceStatus(ctx, devID, store.DeviceApproved); err != nil {
		t.Fatal(err)
	}
	if _, out := e.call("GET", "/api/v1/pair/"+devID, "", nil); out["status"] != "approved" {
		t.Fatalf("statut: %v", out)
	}

	// Une autre clé ne peut pas répondre au défi.
	other, _ := age.GenerateHybridIdentity()
	_, ch := e.call("POST", "/api/v1/session/challenge", "", map[string]string{"device_id": devID})
	ct, _ := base64.StdEncoding.DecodeString(ch["ciphertext"].(string))
	if _, err := age.Decrypt(bytes.NewReader(ct), other); err == nil {
		t.Fatal("défi lisible sans la clé de l'appareil")
	}
	if code, out := e.call("POST", "/api/v1/session", "", map[string]string{
		"device_id": devID, "challenge_id": ch["challenge_id"].(string),
		"response": base64.StdEncoding.EncodeToString(make([]byte, 32)),
	}); code != 401 || out["code"] != CodeExpired {
		t.Fatalf("mauvaise réponse: %d %v", code, out)
	}

	code, sess := e.login(devID, id)
	if code != 200 || sess["token"] == "" {
		t.Fatalf("session: %d %v", code, sess)
	}
	tok := sess["token"].(string)
	code, sum := e.call("GET", "/api/v1/summary", tok, nil)
	if code != 200 || sum["instance"] != "vps1" {
		t.Fatalf("summary: %d %v", code, sum)
	}
	if code, out := e.call("GET", "/api/v1/findings?severity=HIGH", tok, nil); code != 200 || out["findings"] == nil {
		t.Fatalf("findings: %d %v", code, out)
	}
	if code, out := e.call("GET", "/api/v1/vulns/NOPE", tok, nil); code != 404 || out["code"] != CodeNotFound {
		t.Fatalf("vuln: %d %v", code, out)
	}
	if code, out := e.call("GET", "/api/v1/remediation?target=x&vuln=y", tok, nil); code != 404 || out["code"] != CodeNotFound {
		t.Fatalf("remédiation: %d %v", code, out)
	}
	if code, out := e.call("GET", "/api/v1/announcements?matched=1", tok, nil); code != 200 || out["announcements"] == nil {
		t.Fatalf("veille: %d %v", code, out)
	}

	// Un appareil ne révoque que lui-même, puis tout est refusé.
	if code, _ := e.call("DELETE", "/api/v1/pair/autre", tok, nil); code != 403 {
		t.Fatal("révocation d'un autre appareil acceptée")
	}
	if code, _ := e.call("DELETE", "/api/v1/pair/"+devID, tok, nil); code != 200 {
		t.Fatal("révocation")
	}
	if code, out := e.call("GET", "/api/v1/summary", tok, nil); code != 401 || out["code"] != CodeUnauthorized {
		t.Fatalf("session après révocation: %d %v", code, out)
	}
	if code, out := e.login(devID, id); code != 403 || out["code"] != CodeRevoked {
		t.Fatalf("défi après révocation: %d %v", code, out)
	}
}

func TestX25519Accepted(t *testing.T) {
	e := setup(t)
	id, _ := age.GenerateX25519Identity() //nolint:staticcheck // SA1019 : on vérifie justement que les anciennes clés restent acceptées
	pc, _, _ := e.st.CreatePairCode(context.Background())
	code, out := e.call("POST", "/api/v1/pair", "", map[string]string{"code": pc, "device_name": "PC", "recipient": id.Recipient().String()})
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	d, _ := e.st.GetDevice(context.Background(), out["device_id"].(string))
	if d.PostQuantum {
		t.Fatal("X25519 ne doit pas être marqué post-quantique")
	}
}

func TestRateLimit(t *testing.T) {
	e := setup(t)
	var last int
	for range 35 {
		last, _ = e.call("POST", "/api/v1/pair", "", map[string]string{"code": "x", "device_name": "PC", "recipient": "age1x"})
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("pas de limitation: %d", last)
	}
}
