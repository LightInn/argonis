package web

import (
	"context"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Une analyse coupée par l'arrêt du collecteur : l'aperçu la dit interrompue, en une phrase,
// sans « en échec », sans message brut et sans l'alerte « La dernière analyse a échoué ».
func TestOverviewInterruptedScan(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	id, err := st.StartScan(ctx, "match")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InterruptScan(ctx, id); err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	_, b, _ := get(t, srv.Handler(), "GET", "/", nil)
	if !strings.Contains(b, "interrompue par l'arrêt du collecteur, elle reprend au redémarrage") {
		t.Fatal("l'analyse doit être dite interrompue")
	}
	for _, bad := range []string{"en échec", "a échoué", "<summary>détails</summary>", `class="dot err"`} {
		if strings.Contains(b, bad) {
			t.Errorf("analyse interrompue : %q ne doit pas paraître", bad)
		}
	}
	if s, _ := st.Scans(ctx, store.WholeFleet, 1); s[0].Status != store.ScanInterrupted {
		t.Fatalf("statut : %q", s[0].Status)
	}
}
