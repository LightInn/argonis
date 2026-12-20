package collector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/notify"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

func TestReportSlot(t *testing.T) {
	loc := time.UTC
	// lundi 21 déc. 2026, 9 h
	for now, want := range map[time.Time]time.Time{
		time.Date(2026, 12, 21, 9, 0, 0, 0, loc):  time.Date(2026, 12, 21, 9, 0, 0, 0, loc),
		time.Date(2026, 12, 21, 8, 59, 0, 0, loc): time.Date(2026, 12, 14, 9, 0, 0, 0, loc),
		time.Date(2026, 12, 23, 12, 0, 0, 0, loc): time.Date(2026, 12, 21, 9, 0, 0, 0, loc),
		time.Date(2026, 12, 20, 23, 0, 0, 0, loc): time.Date(2026, 12, 14, 9, 0, 0, 0, loc),
	} {
		if got := ReportSlot(now, time.Monday, 9); !got.Equal(want) {
			t.Errorf("%s : %s, attendu %s", now, got, want)
		}
	}
}

func TestReportTickSendsWeeklyAndOnRequest(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	var calls atomic.Int32
	var body atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		body.Store(string(buf[:n]))
	}))
	defer srv.Close()
	hooks, _ := notify.ParseHooks("json:" + srv.URL)
	c := &Collector{Store: st, Version: "test", Report: ReportConfig{On: true, Day: time.Monday, Hour: 9, Hooks: hooks}}
	mon := time.Date(2026, 12, 21, 10, 0, 0, 0, time.Local)

	c.reportTick(ctx, mon)
	if calls.Load() != 0 {
		t.Fatal("le premier passage ne fait que noter la date")
	}
	c.reportTick(ctx, mon.AddDate(0, 0, 6)) // dimanche : pas encore le créneau
	if calls.Load() != 0 {
		t.Fatal("pas avant le créneau")
	}
	next := mon.AddDate(0, 0, 7)
	c.reportTick(ctx, next)
	c.reportTick(ctx, next.Add(time.Hour))
	if calls.Load() != 1 || !strings.Contains(body.Load().(string), `"report":true`) {
		t.Fatalf("un envoi par semaine : %d", calls.Load())
	}
	if res, _ := st.Meta(ctx, store.MetaReportResult); !strings.Contains(res, "ok : 1 destination") {
		t.Errorf("résultat : %q", res)
	}

	// « Envoyer maintenant » : part tout de suite, sans décaler le prochain créneau.
	_ = st.SetMeta(ctx, store.MetaReportRequest, "x")
	c.reportTick(ctx, next.Add(2*time.Hour))
	if calls.Load() != 2 {
		t.Fatal("la demande du dashboard doit partir")
	}
	if last, _ := st.Meta(ctx, store.MetaReportLast); !store.ParseTime(last).Equal(next.UTC().Truncate(time.Second)) {
		t.Errorf("créneau décalé : %s", last)
	}

	// Désactivé : seul « Envoyer maintenant » envoie. Sans destination : le dire.
	c.Report.On = false
	c.reportTick(ctx, next.AddDate(0, 0, 7))
	c.Report.Hooks = nil
	_ = st.SetMeta(ctx, store.MetaReportRequest, "x")
	c.reportTick(ctx, next.AddDate(0, 0, 7))
	if calls.Load() != 2 {
		t.Fatalf("%d envois", calls.Load())
	}
	if res, _ := st.Meta(ctx, store.MetaReportResult); !strings.Contains(res, "aucune destination") {
		t.Errorf("résultat : %q", res)
	}
}

func TestReportRetriesHourlyAfterAFailure(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	hooks, _ := notify.ParseHooks("json:" + srv.URL)
	c := &Collector{Store: st, Version: "test", Report: ReportConfig{On: true, Day: time.Monday, Hour: 9, Hooks: hooks}}
	mon := time.Date(2026, 12, 21, 10, 0, 0, 0, time.Local)
	c.reportTick(ctx, mon.AddDate(0, 0, -7))
	c.reportTick(ctx, mon)
	c.reportTick(ctx, mon.Add(10*time.Second))
	if calls.Load() != 1 {
		t.Fatalf("une tentative par heure au plus : %d", calls.Load())
	}
	c.reportTick(ctx, mon.Add(time.Hour))
	if calls.Load() != 2 {
		t.Fatalf("nouvelle tentative au bout d'une heure : %d", calls.Load())
	}
}
