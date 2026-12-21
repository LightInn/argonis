package main

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/link"
	"github.com/LightInn/argonis/internal/secondary"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Sans root, la configuration d'un secondaire enregistré est illisible : la commande doit le
// dire et demander sudo, jamais conseiller de refaire le setup (cela casserait la liaison).
func TestUnregisteredUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root lit tout")
	}
	dir := t.TempDir()
	env := filepath.Join(dir, "secondary.env")
	if err := os.WriteFile(env, []byte("ARGONIS_PRIMARY_URL=https://srv1.exemple.org:8485\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(env, 0); err != nil {
		t.Fatal(err)
	}
	msg := unregistered(env, "status", "lancez sudo argonis setup").Error()
	if !strings.Contains(msg, "lancez sudo argonis status") || strings.Contains(msg, "setup") || strings.Contains(msg, "non enregistré") {
		t.Fatalf("lecture refusée mal dite : %q", msg)
	}
	msg = unregistered(filepath.Join(dir, "absent.env"), "status", "lancez sudo argonis setup").Error()
	if !strings.Contains(msg, "non enregistré") || !strings.Contains(msg, "setup") {
		t.Fatalf("secondaire non enregistré mal dit : %q", msg)
	}
}

// startTestPrimary : un principal qui accepte les secondaires, sur un port local.
func startTestPrimary(t *testing.T) (st *store.Store, url, pin string) {
	t.Helper()
	st = storetest.Open(t)
	cert, pin, err := link.LoadOrCreateCert(filepath.Join(t.TempDir(), "tls"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer((&link.Server{Store: st, Version: "v0.19.0"}).Handler())
	srv.TLS = link.ServerTLS(cert)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return st, srv.URL, pin
}

// joinAs enregistre la machine sous name, avec un jeton neuf, et écrit secondary.env.
func joinAs(t *testing.T, st *store.Store, url, pin, name, keyPath, conf string) {
	t.Helper()
	ctx := context.Background()
	secret, _, err := st.CreateJoinToken(ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := secondary.Join(ctx, url, link.Token{Pin: pin, Secret: secret}.String(), name, keyPath, conf, "0.18.0"); err != nil {
		t.Fatal(err)
	}
}

// cleanArgonisEnv vide l'environnement du test de toute configuration Argonis.
func cleanArgonisEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"ARGONIS_NODE_NAME", "ARGONIS_NODE_KEY", "ARGONIS_PRIMARY_URL", "ARGONIS_PRIMARY_PIN", "ARGONIS_DOCKER"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	t.Cleanup(unloadEnvFiles)
}

// Reproduction des vrais serveurs : la machine, installée sous son nom court (argonis.env et
// secondary.env), est renommée puis enregistrée de nouveau sous son nom complet, l'ancien
// nom révoqué. Le service lit secondary.env en dernier (systemd) et parle sous le nom complet ;
// `argonis status` lisait argonis.env d'abord, parlait sous le nom court et recevait « machine
// inconnue ou révoquée (HTTP 401) ». Il doit interroger le principal comme le service.
func TestStatusSpeaksLikeTheService(t *testing.T) {
	ctx := context.Background()
	st, url, pin := startTestPrimary(t)
	dir := t.TempDir()
	mainEnv, secEnv, key := filepath.Join(dir, "argonis.env"), filepath.Join(dir, "secondary.env"), filepath.Join(dir, "node.key")
	if err := os.WriteFile(mainEnv, []byte("ARGONIS_NODE_NAME=srv2\nARGONIS_DOCKER=auto\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	joinAs(t, st, url, pin, "srv2", key, secEnv)
	if err := st.RevokeNode(ctx, "srv2"); err != nil {
		t.Fatal(err)
	}
	joinAs(t, st, url, pin, "srv2-exemple", key, secEnv) // deuxième enregistrement, argonis.env inchangé

	for _, tc := range []struct {
		name  string
		files []string
	}{
		{"fichiers du service seuls", []string{mainEnv, secEnv}},
		// `argonis status` charge d'abord les fichiers du principal (withEnv) : ils ne doivent
		// rien laisser à la vérification du secondaire.
		{"après les fichiers du principal", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cleanArgonisEnv(t)
			if tc.files == nil {
				loadEnvFile(mainEnv)
				tc.files = []string{mainEnv, secEnv}
			}
			loadSecondaryEnv(tc.files...)
			cfg, err := config.FromEnv()
			if err != nil {
				t.Fatal(err)
			}
			if cfg.NodeName != "srv2-exemple" {
				t.Fatalf("nom lu : %q, le service parle sous srv2-exemple", cfg.NodeName)
			}
			if err := secondaryStatus(ctx, cfg, nil); err != nil {
				t.Fatalf("status refusé alors que le service est reconnu : %v", err)
			}
		})
	}

	// Enregistrée de nouveau sans redémarrer le service : il parle encore sous l'ancien nom,
	// révoqué. status vérifie avec l'identité du service, et le dit.
	cleanArgonisEnv(t)
	loadSecondaryEnv(mainEnv, secEnv)
	cfg, err := config.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	err = secondaryStatus(ctx, cfg, map[string]string{"ARGONIS_NODE_NAME": "srv2"})
	if err == nil || !strings.Contains(err.Error(), "machine srv2 ") {
		t.Fatalf("le service parle sous srv2, révoqué : %v", err)
	}
}

// L'environnement d'un processus : variables séparées par un octet nul, seules celles
// d'Argonis gardées.
func TestReadEnviron(t *testing.T) {
	p := filepath.Join(t.TempDir(), "environ")
	if err := os.WriteFile(p, []byte("PATH=/usr/bin\x00ARGONIS_NODE_NAME=srv2\x00ARGONIS_PRIMARY_URL=https://a=b\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := readEnviron(p)
	if len(got) != 2 || got["ARGONIS_NODE_NAME"] != "srv2" || got["ARGONIS_PRIMARY_URL"] != "https://a=b" {
		t.Fatalf("%v", got)
	}
	if readEnviron(filepath.Join(t.TempDir(), "absent")) != nil {
		t.Fatal("un processus disparu n'a pas d'environnement")
	}
}
