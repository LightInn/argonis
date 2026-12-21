package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/link"
	"github.com/LightInn/argonis/internal/store"
)

// holdWriteLock tient le verrou d'écriture de la base, comme le collecteur pendant une longue
// écriture (sa mise à niveau de la base après une mise à jour). release le rend.
func holdWriteLock(t *testing.T, path string) (release func()) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(context.Background(), `BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	var once bool
	release = func() {
		if !once {
			once = true
			_, _ = conn.ExecContext(context.Background(), `COMMIT`)
			_ = conn.Close()
			_ = db.Close()
		}
	}
	t.Cleanup(release)
	return release
}

// tokenSetup : une base de principal, la réception des secondaires et son certificat.
func tokenSetup(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "argonis.db")
	st, err := store.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	tls := filepath.Join(dir, "tls")
	if _, _, err := link.LoadOrCreateCert(tls); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARGONIS_DB", path)
	t.Setenv("ARGONIS_INGEST_LISTEN", "127.0.0.1:9")
	t.Setenv("ARGONIS_TLS_DIR", tls)
	return path
}

// patient raccourcit l'attente des commandes et rend ce qu'elles écrivent sur la sortie
// d'erreur.
func patient(t *testing.T, d time.Duration) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	oldP, oldW := commandPatience, commandErr
	commandPatience, commandErr = d, &buf
	t.Cleanup(func() { commandPatience, commandErr = oldP, oldW })
	return &buf
}

// `argonis token` pendant que le collecteur tient la base : il dit ce qu'il attend dès la
// première seconde, et renonce au bout de sa borne avec une phrase. Avant, il attendait en
// silence (une minute par essai, quatre essais) : « tourne dans le vide ».
func TestTokenSaysWhatItWaitsFor(t *testing.T) {
	path := tokenSetup(t)
	holdWriteLock(t, path)
	said := patient(t, 3*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	start := time.Now()
	err := runToken(ctx, nil)
	took := time.Since(start)
	if !errors.Is(err, store.ErrBusy) {
		t.Fatalf("base tenue : %v après %s (ErrBusy attendu)", err, took.Round(time.Millisecond))
	}
	if took > 8*time.Second {
		t.Fatalf("la borne n'est pas tenue : %s", took)
	}
	if got := said.String(); strings.Count(got, "La base est occupée") != 1 {
		t.Fatalf("la commande doit dire une fois ce qu'elle attend : %q", got)
	}
}

// Le verrou rendu pendant l'attente : le jeton est créé, après la phrase d'attente.
func TestTokenWaitsThenSucceeds(t *testing.T) {
	path := tokenSetup(t)
	release := holdWriteLock(t, path)
	said := patient(t, 30*time.Second)
	go func() { time.Sleep(1500 * time.Millisecond); release() }()
	if err := runToken(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(said.String(), "La base est occupée") {
		t.Fatalf("attente non dite : %q", said.String())
	}
}

// Juste après une mise à jour, la base demande une mise à niveau que la commande ferait
// elle-même, pendant que le collecteur tient le verrou : même garantie à l'ouverture.
func TestCommandOpenWaitsForMigration(t *testing.T) {
	path := tokenSetup(t)
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(context.Background(), `DROP INDEX vulns_sheet`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	holdWriteLock(t, path)
	said := patient(t, 3*time.Second)
	start := time.Now()
	_, err = openCommandStore(context.Background(), path)
	if !errors.Is(err, store.ErrBusy) || time.Since(start) > 8*time.Second {
		t.Fatalf("ouverture, base tenue : %v après %s", err, time.Since(start))
	}
	if !strings.Contains(said.String(), "La base est occupée") {
		t.Fatalf("attente non dite : %q", said.String())
	}
}
