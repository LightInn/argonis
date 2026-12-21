package web

import (
	"context"
	"net/http"
	"net/http/httptest"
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
	if err := st.InterruptScan(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	_, b, _ := get(t, srv.Handler(), "GET", "/", nil)
	if !strings.Contains(b, strings.ReplaceAll(store.ScanResumesMessage, "'", "&#39;")) {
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
	d, err := srv.statusData(httptest.NewRequestWithContext(ctx, http.MethodGet, "/", http.NoBody))
	if err != nil {
		t.Fatal(err)
	}
	if a := scanAlerts(d); len(a) != 0 {
		t.Fatalf("aucune alerte pour une analyse interrompue : %+v", a)
	}
}

// Une analyse que rien n'a pu clore (arrêt brutal, mémoire épuisée), close au redémarrage du
// collecteur : un échec, avec son alerte, même pendant la relance, pour qu'une analyse tuée à
// chaque fois se voie.
func TestKilledScanAlerts(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	if _, err := st.StartScan(ctx, "full"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.MarkInterrupted(ctx); err != nil { // le redémarrage la trouve « running »
		t.Fatal(err)
	}
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	alerted := func(when string) {
		t.Helper()
		d, err := srv.statusData(httptest.NewRequestWithContext(ctx, http.MethodGet, "/", http.NoBody))
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range scanAlerts(d) {
			if a.Title == "La dernière analyse a été coupée net" {
				return
			}
		}
		t.Fatalf("%s : pas d'alerte (%+v)", when, scanAlerts(d))
	}
	alerted("avant la relance")
	if kind, _ := st.TakeScanRequests(ctx); kind != "full" {
		t.Fatalf("relance : %q", kind)
	}
	if _, err := st.StartScan(ctx, "full"); err != nil {
		t.Fatal(err)
	}
	alerted("pendant la relance")
}
