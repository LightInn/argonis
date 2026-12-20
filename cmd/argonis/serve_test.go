package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/web"
)

// L'ouverture qui échoue (dossier absent) est affichée et retentée sans fin ; elle réussit dès
// que la cause disparaît, sans redémarrer le processus.
func TestOpenWhileServingRetries(t *testing.T) {
	oldFirst, oldMax := openRetryFirst, openRetryMax
	defer func() { openRetryFirst, openRetryMax = oldFirst, oldMax }()
	openRetryFirst, openRetryMax = 20*time.Millisecond, 50*time.Millisecond
	o, err := web.NewOpening("test")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "absent")
	go func() {
		for o.Cause() == "" {
			time.Sleep(5 * time.Millisecond)
		}
		_ = os.Mkdir(dir, 0o700)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := openWhileServing(ctx, filepath.Join(dir, "a.db"), o, make(chan error))
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	if c := o.Cause(); c != "base introuvable ou impossible à créer (dossier absent ?)" {
		t.Errorf("cause : %q", c)
	}

	// Arrêt demandé pendant les essais : on rend la main.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel2()
	if _, err := openWhileServing(ctx2, filepath.Join(t.TempDir(), "x", "a.db"), o, make(chan error)); err == nil {
		t.Fatal("arrêt attendu")
	}
}
