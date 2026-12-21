package link

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

func TestTokenRoundTrip(t *testing.T) {
	tok := Token{Pin: strings.Repeat("ab", 32), Secret: "s3cr3t"}
	got, err := ParseToken(tok.String())
	if err != nil || got != tok {
		t.Fatalf("%v %+v", err, got)
	}
	for _, bad := range []string{"", "argonis1.", "argonis1.AAAA.x", "autre." + tok.String()} {
		if _, err := ParseToken(bad); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
}

func TestSignVerify(t *testing.T) {
	key, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "node.key"))
	if err != nil {
		t.Fatal(err)
	}
	pub := PublicKeyString(key)
	now := time.Now()
	sig := Sign(key, "POST", "/v1/report", "vps2", now.Unix(), []byte("corps"))
	ts := strconv.FormatInt(now.Unix(), 10)
	if err := Verify(pub, "POST", "/v1/report", "vps2", ts, sig, []byte("corps"), now); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func() error{
		"corps modifié":  func() error { return Verify(pub, "POST", "/v1/report", "vps2", ts, sig, []byte("autre"), now) },
		"chemin modifié": func() error { return Verify(pub, "POST", "/v1/join", "vps2", ts, sig, []byte("corps"), now) },
		"autre machine":  func() error { return Verify(pub, "POST", "/v1/report", "vps3", ts, sig, []byte("corps"), now) },
		"rejeu tardif": func() error {
			return Verify(pub, "POST", "/v1/report", "vps2", ts, sig, []byte("corps"), now.Add(10*time.Minute))
		},
	}
	for name, f := range cases {
		if f() == nil {
			t.Errorf("%s : signature acceptée", name)
		}
	}
	// La clé est relue à l'identique.
	again, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "node.key"))
	if err != nil || PublicKeyString(again) == pub {
		t.Fatal("une nouvelle machine doit avoir une nouvelle clé")
	}
}

type primary struct {
	st  *store.Store
	url string
	pin string
}

func startPrimary(t *testing.T) primary {
	t.Helper()
	st := storetest.Open(t)
	cert, pin, err := LoadOrCreateCert(filepath.Join(t.TempDir(), "tls"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer((&Server{Store: st, Version: "v1.2.3"}).Handler())
	srv.TLS = ServerTLS(cert)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return primary{st: st, url: srv.URL, pin: pin}
}

func newSecondary(t *testing.T, p primary, name string) *Client {
	t.Helper()
	key, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "node.key"))
	if err != nil {
		t.Fatal(err)
	}
	return NewClient(p.url, p.pin, name, key)
}

func TestJoinAndReport(t *testing.T) {
	ctx := context.Background()
	p := startPrimary(t)
	if err := p.st.SaveCoolifyResources(ctx, []store.CoolifyResource{{ID: 3, UUID: "app999", Name: "api", Kind: "application", Project: "Perso / production"}}); err != nil {
		t.Fatal(err)
	}
	secret, _, err := p.st.CreateJoinToken(ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	c := newSecondary(t, p, "vps2")
	if err := c.Join(ctx, "mauvais", "test"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("jeton faux accepté : %v", err)
	}
	// Mauvaise empreinte : la connexion TLS est refusée avant tout envoi.
	evil := NewClient(p.url, strings.Repeat("00", 32), "vps2", c.Key)
	if err := evil.Join(ctx, secret, "test"); err == nil || !strings.Contains(err.Error(), "certificat du principal inattendu") {
		t.Fatalf("empreinte fausse acceptée : %v", err)
	}
	if err := c.Join(ctx, secret, "test"); err != nil {
		t.Fatal(err)
	}
	// Le jeton reste valable pendant sa durée, pour une autre machine…
	c3 := newSecondary(t, p, "vps3")
	if err := c3.Join(ctx, secret, "test"); err != nil {
		t.Fatal(err)
	}
	// … mais personne ne peut prendre le nom d'une machine existante avec une autre clé.
	thief := newSecondary(t, p, "vps2")
	if err := thief.Join(ctx, secret, "test"); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("usurpation de nom acceptée : %v", err)
	}
	// Une machine non enregistrée ne peut rien envoyer.
	if _, err := thief.Missing(ctx, []string{"sha256:x"}); err == nil {
		t.Fatal("clé inconnue acceptée")
	}

	missing, err := c.Missing(ctx, []string{"sha256:api"})
	if err != nil || len(missing) != 1 {
		t.Fatalf("missing: %v %v", missing, err)
	}
	rep := report.Report{
		Version: "test", IntervalS: 3600, HostName: "vps2.exemple.org", DockerOK: true,
		Host: report.Inventory{Packages: []report.Package{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1~deb12u2"}}},
		Containers: []report.Container{{
			Name: "app999-123456789012", Image: "api:latest", ImageID: "sha256:api", State: "running",
			Labels: map[string]string{"coolify.applicationId": "3"},
		}},
		Images: map[string]report.Inventory{"sha256:api": {Packages: []report.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"}}}},
	}
	if err := c.Send(ctx, rep); err != nil {
		t.Fatal(err)
	}
	if c.PrimaryVersion != "v1.2.3" {
		t.Fatalf("version du principal non annoncée : %q", c.PrimaryVersion)
	}
	if missing, _ := c.Missing(ctx, []string{"sha256:api"}); len(missing) != 0 {
		t.Fatalf("l'image envoyée doit être connue : %v", missing)
	}
	// Une autre machine ne profite pas de cet inventaire : les sources sont cloisonnées.
	if missing, _ := c3.Missing(ctx, []string{"sha256:api"}); len(missing) != 1 {
		t.Fatal("les images doivent être propres à chaque machine")
	}

	ts, err := p.st.TargetSummary(ctx, "vps2/container:app999")
	if err != nil || ts.CoolifyName != "api" || ts.Node != "vps2" || ts.Packages != 1 {
		t.Fatalf("cible: %+v %v", ts, err)
	}
	host, err := p.st.TargetSummary(ctx, "vps2/host")
	if err != nil || host.Name != "vps2.exemple.org" || host.Packages != 1 {
		t.Fatalf("hôte: %+v %v", host, err)
	}
	if kind, _ := p.st.TakeScanRequests(ctx); kind != "match" {
		t.Fatalf("une correspondance OSV doit être demandée, got %q", kind)
	}
	// Le même inventaire, renvoyé au tour suivant du secondaire : rien à rapprocher de plus.
	// Chaque envoi relançait un rapprochement complet au principal.
	if err := c.Send(ctx, rep); err != nil {
		t.Fatal(err)
	}
	if kind, _ := p.st.TakeScanRequests(ctx); kind != "" {
		t.Fatalf("inventaire identique : aucune correspondance ne doit être demandée, got %q", kind)
	}
	// Un paquet nouveau en demande une.
	rep.Host.Packages = append(rep.Host.Packages, report.Package{Ecosystem: "Debian:12", Name: "curl", Version: "7.88.1-10+deb12u5"})
	if err := c.Send(ctx, rep); err != nil {
		t.Fatal(err)
	}
	if kind, _ := p.st.TakeScanRequests(ctx); kind != "match" {
		t.Fatalf("paquet nouveau : une correspondance doit être demandée, got %q", kind)
	}
	rep.Host.Packages = rep.Host.Packages[:1]
	nodes, _ := p.st.Nodes(ctx, store.WholeFleet)
	if len(nodes) != 2 || nodes[0].Name != "vps2" || nodes[0].LastSeen.IsZero() || nodes[0].Interval != time.Hour {
		t.Fatalf("machines: %+v", nodes)
	}
	if !nodes[1].Silent(time.Now()) || nodes[0].Silent(time.Now()) {
		t.Fatal("vps3 n'a rien envoyé : elle doit être silencieuse, pas vps2")
	}

	// Révocation : envois refusés, cibles retirées.
	if err := p.st.RevokeNode(ctx, "vps2"); err != nil {
		t.Fatal(err)
	}
	if err := c.Send(ctx, rep); err == nil {
		t.Fatal("machine révoquée acceptée")
	}
	if _, err := p.st.TargetSummary(ctx, "vps2/host"); err == nil {
		t.Fatal("les cibles d'une machine révoquée doivent disparaître")
	}
}

func TestOversizedReportRejected(t *testing.T) {
	ctx := context.Background()
	p := startPrimary(t)
	secret, _, _ := p.st.CreateJoinToken(ctx, time.Hour)
	c := newSecondary(t, p, "vps2")
	if err := c.Join(ctx, secret, "test"); err != nil {
		t.Fatal(err)
	}
	rep := report.Report{DockerOK: true, Containers: make([]report.Container, report.MaxContainers+1)}
	if err := c.Send(ctx, rep); err == nil || !strings.Contains(err.Error(), "trop de conteneurs") {
		t.Fatalf("envoi démesuré accepté : %v", err)
	}
}

func TestExpiredToken(t *testing.T) {
	ctx := context.Background()
	p := startPrimary(t)
	secret, _, _ := p.st.CreateJoinToken(ctx, -time.Minute)
	if err := newSecondary(t, p, "vps2").Join(ctx, secret, "test"); err == nil {
		t.Fatal("jeton expiré accepté")
	}
}
