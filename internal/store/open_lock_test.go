package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// Ouvrir une base à jour ne prend pas le verrou d'écriture : une commande lancée pendant
// que le collecteur écrit (argonis update, export) ne doit pas attendre ni échouer.
func TestOpenDoesNotWaitForTheWriter(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "argonis.db")
	st, err := Open(ctx, path)
	must(t, err)
	defer func() { _ = st.Close() }()
	tx, err := st.db.BeginTx(ctx, nil)
	must(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(ctx, `INSERT INTO scan_requests(requested_at, kind) VALUES ('x', 'full')`)
	must(t, err) // le collecteur tient le verrou d'écriture

	done := make(chan error, 1)
	go func() {
		other, err := Open(ctx, path)
		if err == nil {
			err = other.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		must(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("l'ouverture attend le verrou d'écriture alors qu'elle n'a rien à écrire")
	}
}
