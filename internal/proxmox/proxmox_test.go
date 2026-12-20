package proxmox

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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

	c, err := New(srv.URL, "argonis@pve!lecture=secret", "pve1", ca)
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

	bad, _ := New(srv.URL, "argonis@pve!lecture=faux", "pve1", ca)
	if _, err := bad.Guests(context.Background()); err == nil || !strings.Contains(err.Error(), "PVEAuditor") {
		t.Fatalf("jeton refusé : %v", err)
	}
}

func TestNewChecksToken(t *testing.T) {
	for _, tok := range []string{"", "secret", "argonis@pve=secret"} {
		if _, err := New("", tok, "pve1", nil); err == nil {
			t.Errorf("jeton %q accepté", tok)
		}
	}
	if _, err := New("", "argonis@pve!lecture=secret", "pve1", []byte("pas un PEM")); err == nil {
		t.Error("certificat racine illisible accepté")
	}
}
