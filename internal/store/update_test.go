package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Une mise à jour dont le processus a disparu ne doit pas bloquer les suivantes.
func TestUpdateStateTimeout(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.StartUpdate(ctx, "téléchargement de v1.2.3"))
	if s, msg := st.UpdateState(ctx); s != "running" || msg != "téléchargement de v1.2.3" {
		t.Fatalf("juste après le début : %q %q", s, msg)
	}
	must(t, st.SetMeta(ctx, MetaUpdateSince, time.Now().Add(-UpdateTimeout-time.Minute).UTC().Format(time.RFC3339)))
	if s, msg := st.UpdateState(ctx); s != "error" || !strings.Contains(msg, "n'a pas abouti") {
		t.Errorf("trop ancienne : %q %q", s, msg)
	}
	// Posé par une version qui ne notait pas le début : relançable aussi.
	must(t, st.SetMeta(ctx, MetaUpdateSince, ""))
	if s, _ := st.UpdateState(ctx); s != "error" {
		t.Errorf("sans date de début : %q", s)
	}
	must(t, st.SetMeta(ctx, MetaUpdateState, "ok"))
	if s, _ := st.UpdateState(ctx); s != "ok" {
		t.Errorf("terminée : %q", s)
	}
}
