package main

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/link"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Le pod du chart en mode secondaire n'a que son environnement : le jeton d'ajout donne
// l'empreinte et l'adresse du principal (ARGONIS_PRIMARY_URL la remplace), l'enregistrement se
// fait au premier démarrage, et un pod recréé avec sa clé reprend sans jeton valable.
func TestSecondaryFromEnv(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	cert, pin, err := link.LoadOrCreateCert(filepath.Join(t.TempDir(), "tls"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer((&link.Server{Store: st, Version: "v0.0.1"}).Handler())
	srv.TLS = link.ServerTLS(cert)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	secret, _, err := st.CreateJoinToken(ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "node.key")
	if _, err := link.LoadOrCreateKey(keyPath); err != nil { // le Secret monté par le chart
		t.Fatal(err)
	}

	// Jeton sans adresse : il faut ARGONIS_PRIMARY_URL.
	t.Setenv(envJoinToken, link.Token{Pin: pin, Secret: secret}.String())
	cfg := config.Config{NodeName: "preprod", NodeKey: keyPath}
	if _, err := joinFromEnv(&cfg); err == nil || !strings.Contains(err.Error(), "join.url") {
		t.Fatalf("adresse manquante : %v", err)
	}
	cfg = config.Config{NodeName: "preprod", NodeKey: keyPath, PrimaryURL: srv.URL + "/"}
	got, err := joinFromEnv(&cfg)
	if err != nil || got != secret || cfg.PrimaryPin != pin || cfg.PrimaryURL != srv.URL {
		t.Fatalf("configuration : %q %v %+v", got, err, cfg)
	}
	key, err := link.LoadOrCreateKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	c := link.NewClient(cfg.PrimaryURL, cfg.PrimaryPin, cfg.NodeName, key)
	if err := ensureJoined(ctx, c, got); err != nil {
		t.Fatalf("premier démarrage : %v", err)
	}
	if k, ok, err := st.NodeKey(ctx, "preprod"); err != nil || !ok || k != link.PublicKeyString(key) {
		t.Fatalf("machine enregistrée : %v %v", ok, err)
	}

	// Pod recréé une fois le jeton expiré : la clé suffit.
	if err := ensureJoined(ctx, c, "jeton-expire"); err != nil {
		t.Fatalf("redémarrage sans jeton valable : %v", err)
	}

	// Une autre clé sous le même nom : refus expliqué, rien n'est remplacé.
	other, err := link.LoadOrCreateKey(filepath.Join(t.TempDir(), "autre.key"))
	if err != nil {
		t.Fatal(err)
	}
	err = ensureJoined(ctx, link.NewClient(cfg.PrimaryURL, cfg.PrimaryPin, cfg.NodeName, other), got)
	if err == nil || !strings.Contains(err.Error(), "autre clé") {
		t.Fatalf("autre clé : %v", err)
	}
	// Jeton inconnu pour une machine inconnue : il dit comment en avoir un.
	err = ensureJoined(ctx, link.NewClient(cfg.PrimaryURL, cfg.PrimaryPin, "lab", other), "inconnu")
	if err == nil || !strings.Contains(err.Error(), "join.token") {
		t.Fatalf("jeton refusé : %v", err)
	}

	// Révoquée dans le dashboard, puis pod recréé dans l'heure du jeton : elle ne revient pas
	// seule, et le refus dit comment la rétablir.
	if err := st.RevokeNode(ctx, "preprod"); err != nil {
		t.Fatal(err)
	}
	err = ensureJoined(ctx, c, got)
	if err == nil || !strings.Contains(err.Error(), "révoquée") || !strings.Contains(err.Error(), "join.token") {
		t.Fatalf("révoquée : %v", err)
	}
	if _, ok, _ := st.NodeKey(ctx, "preprod"); ok {
		t.Fatal("la machine révoquée est revenue")
	}

	// Configuration écrite par secondary join : le jeton de l'environnement ne la change pas.
	cfg = config.Config{NodeName: "srv-a", PrimaryURL: "https://vps1.exemple.org:8485", PrimaryPin: "ab"}
	if got, err := joinFromEnv(&cfg); err != nil || got != "" || cfg.PrimaryPin != "ab" {
		t.Fatalf("configuration écrite : %q %v %+v", got, err, cfg)
	}
}
