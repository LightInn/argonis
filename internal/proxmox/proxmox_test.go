package proxmox

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGuests(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "PVEAPIToken=argonis@pve!lecture=secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api2/json/nodes/pve1/lxc": // vmid en chaîne, pid en nombre : les deux se voient
			_, _ = w.Write([]byte(`{"data":[{"vmid":"101","name":"web","status":"running","pid":4242},{"vmid":102,"name":"vieux","status":"stopped"}]}`))
		case "/api2/json/nodes/pve1/qemu":
			_, _ = w.Write([]byte(`{"data":[{"vmid":200,"name":"win","status":"running","pid":"77"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})

	c, err := New(srv.URL, "argonis@pve!lecture=secret", "pve1", ca, nil)
	if err != nil {
		t.Fatal(err)
	}
	gs, err := c.Guests(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []Guest{
		{VMID: 101, Name: "web", Kind: KindLXC, Status: "running", PID: 4242},
		{VMID: 102, Name: "vieux", Kind: KindLXC, Status: "stopped"},
		{VMID: 200, Name: "win", Kind: KindVM, Status: "running", PID: 77},
	}
	if len(gs) != len(want) {
		t.Fatalf("invités : %+v", gs)
	}
	for i := range want {
		if gs[i] != want[i] {
			t.Errorf("invité %d : %+v, attendu %+v", i, gs[i], want[i])
		}
	}

	bad, _ := New(srv.URL, "argonis@pve!lecture=faux", "pve1", ca, nil)
	if _, err := bad.Guests(context.Background()); err == nil || !strings.Contains(err.Error(), "PVEAuditor") {
		t.Fatalf("jeton refusé : %v", err)
	}
}

func TestNewChecksToken(t *testing.T) {
	for _, tok := range []string{"", "secret", "argonis@pve=secret"} {
		if _, err := New("", tok, "pve1", nil, nil); err == nil {
			t.Errorf("jeton %q accepté", tok)
		}
	}
	if _, err := New("", "argonis@pve!lecture=secret", "pve1", []byte("pas un PEM"), nil); err == nil {
		t.Error("certificat racine illisible accepté")
	}
}

// otherCA : une autorité qui n'a rien signé du serveur de test.
func otherCA(t *testing.T) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Proxmox Virtual Environment"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// Certificat ACME ou importé : ni signé par l'autorité de la grappe, ni au nom de 127.0.0.1.
// Il est accepté s'il est celui du nœud (pveproxy-ssl.pem), refusé sinon avec la marche à suivre.
func TestProxyCertificatePinned(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer srv.Close()
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	ca := otherCA(t)

	c, err := New(srv.URL, "argonis@pve!lecture=secret", "pve1", ca, append([]byte("-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n"), leaf...))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Guests(context.Background()); err != nil {
		t.Fatalf("certificat du nœud refusé : %v", err)
	}
	c, _ = New(srv.URL, "argonis@pve!lecture=secret", "pve1", ca, nil)
	if _, err := c.Guests(context.Background()); err == nil || !strings.Contains(err.Error(), "ARGONIS_PROXMOX_URL") {
		t.Fatalf("certificat inconnu : %v", err)
	}
}

func TestLocalNode(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/hostname"), []byte("pve2.maison.lan\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := LocalNode(root); got != "pve2" {
		t.Fatalf("nœud : %q", got)
	}
}
