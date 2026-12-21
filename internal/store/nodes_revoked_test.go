package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Une machine révoquée ne revient pas avec un jeton antérieur à sa révocation, même encore
// valable (un secondaire en pod rejoue son jeton à chaque démarrage) ; un jeton créé après la
// fait revenir, et une machine active se réenregistre toujours avec le sien.
func TestJoinAfterRevoke(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	before, _, err := st.CreateJoinToken(ctx, time.Hour)
	must(t, err)
	must(t, st.JoinNode(ctx, before, "preprod", "clé", "v1"))
	must(t, st.JoinNode(ctx, before, "preprod", "clé", "v1")) // active : même clé, rien ne change

	// Dates reculées : le jeton à T, la révocation à T+1 s, le jeton suivant maintenant.
	_, err = st.db.ExecContext(ctx, `UPDATE join_tokens SET created_at='2026-01-01T00:00:00Z' WHERE hash=?`, tokenHash(before))
	must(t, err)
	must(t, st.RevokeNode(ctx, "preprod"))
	_, err = st.db.ExecContext(ctx, `UPDATE nodes SET revoked_at='2026-01-01T00:00:01Z' WHERE name='preprod'`)
	must(t, err)

	if err := st.JoinNode(ctx, before, "preprod", "clé", "v1"); !errors.Is(err, ErrRevokedSince) {
		t.Fatalf("jeton d'avant la révocation : %v", err)
	}
	if _, ok, _ := st.NodeKey(ctx, "preprod"); ok {
		t.Fatal("revenue avec le jeton d'avant")
	}
	// Une autre machine prend toujours le jeton d'avant.
	must(t, st.JoinNode(ctx, before, "lab", "clé-lab", "v1"))

	after, _, err := st.CreateJoinToken(ctx, time.Hour)
	must(t, err)
	must(t, st.JoinNode(ctx, after, "preprod", "clé-2", "v1"))
	if k, ok, err := st.NodeKey(ctx, "preprod"); err != nil || !ok || k != "clé-2" {
		t.Fatalf("jeton d'après : %q %v %v", k, ok, err)
	}
	var revokedAt string
	must(t, st.db.QueryRowContext(ctx, `SELECT revoked_at FROM nodes WHERE name='preprod'`).Scan(&revokedAt))
	if revokedAt != "" {
		t.Fatalf("date de révocation gardée : %q", revokedAt)
	}

	// Révoquée de nouveau à la même seconde que le jeton : le doute refuse.
	must(t, st.RevokeNode(ctx, "preprod"))
	_, err = st.db.ExecContext(ctx, `UPDATE join_tokens SET created_at=(SELECT revoked_at FROM nodes WHERE name='preprod') WHERE hash=?`, tokenHash(after))
	must(t, err)
	if err := st.JoinNode(ctx, after, "preprod", "clé-2", "v1"); !errors.Is(err, ErrRevokedSince) {
		t.Fatalf("même seconde : %v", err)
	}
}
