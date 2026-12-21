package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/web"
)

func TestStatus(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.db")
	st, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now()
	if err := st.SetMeta(ctx, store.MetaCollectorAlive, "1.2.3|"+now.Add(-20*time.Second).UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	id, err := st.StartScan(ctx, "full")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.FinishScan(ctx, id, "ok", ""); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceScanSources(ctx, "srv-a", report.RuntimeSourceKinds, []report.Source{
		{Kind: report.SourceDocker, Items: 31},
		{Kind: report.SourceKube, Name: "prod", Error: "kubernetes /api/v1/pods : HTTP 403"},
	}, true); err != nil {
		t.Fatal(err)
	}
	srv, err := web.New(st, "", "9.9.9")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	cfg := config.Config{DBPath: path, Listen: ts.Listener.Addr().String()}
	hc := &http.Client{Timeout: time.Second}

	lines, ok := statusLines(ctx, cfg, now, hc)
	var out bytes.Buffer
	printStatus(&out, lines)
	t.Log("\n" + out.String())
	if !ok {
		t.Fatal("tout répond : ok attendu")
	}
	for _, want := range []string{
		"collecteur  en marche  1.2.3", "réussie il y a", "dashboard   en marche  9.9.9", "base        joignable",
		"source      non lue    -      Kubernetes du cluster prod : 403 sur /api/v1/pods  en échec depuis",
		"source      lue        -      Docker de srv-a : 31 conteneurs",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q absent", want)
		}
	}

	// Collecteur muet, dashboard arrêté : code 1, et chaque ligne le dit.
	ts.Close()
	lines, ok = statusLines(ctx, cfg, now.Add(10*time.Minute), hc)
	out.Reset()
	printStatus(&out, lines)
	t.Log("\n" + out.String())
	if ok || !strings.Contains(out.String(), "muet depuis 10 min") || !strings.Contains(out.String(), "dashboard   injoignable") {
		t.Fatalf("pannes non dites : %s", out.String())
	}

	// Base absente.
	lines, ok = statusLines(ctx, config.Config{DBPath: filepath.Join(t.TempDir(), "x.db"), Listen: cfg.Listen}, now, hc)
	if ok || lines[2].state != "injoignable" {
		t.Fatalf("base absente : %+v", lines[2])
	}
}

// Dashboard qui écoute en attendant sa base : en marche au premier essai ; un échec, avec sa
// cause, rend la ligne fausse (le dashboard ne sert aucune page).
func TestStatusWhileOpening(t *testing.T) {
	o, err := web.NewOpening("9.9.9")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(o)
	defer ts.Close()
	look := func() statusLine {
		return statusWeb(context.Background(), ts.Listener.Addr().String(), time.Now(), &http.Client{Timeout: time.Second})
	}
	if l := look(); !l.ok || l.version != "9.9.9" || l.base != "base en cours d'ouverture" {
		t.Fatalf("premier essai : %+v", l)
	}
	o.Failed("la base est tenue par une autre écriture", true, time.Now().Add(time.Second))
	if l := look(); l.ok || l.state != "attend la base" || l.base != "la base est tenue par une autre écriture" {
		t.Fatalf("base tenue : %+v", l)
	}
	o.Failed("accès à la base refusé", false, time.Now().Add(time.Second))
	if l := look(); l.ok || l.state != "base inaccessible" || l.base != "accès à la base refusé" {
		t.Fatalf("base inaccessible : %+v", l)
	}
}

func TestLocalAddr(t *testing.T) {
	for in, want := range map[string]string{":8484": "127.0.0.1:8484", "0.0.0.0:8484": "127.0.0.1:8484", "[::]:8484": "[::1]:8484", "10.0.0.2:80": "10.0.0.2:80"} {
		if got := localAddr(in); got != want {
			t.Errorf("%s : %s", in, got)
		}
	}
}

// Les sondes des services de la machine ne passent pas par le proxy de l'environnement.
func TestLocalClientIgnoresProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9")
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer ts.Close()
	// Une adresse hors boucle locale : http.DefaultTransport l'enverrait au proxy.
	_, port, _ := net.SplitHostPort(ts.Listener.Addr().String())
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://localhost.:"+port+"/", http.NoBody)
	resp, err := localClient(time.Second).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
}
