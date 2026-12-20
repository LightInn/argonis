package collector

import (
	"context"
	"io"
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

// reportHook : une destination qui compte les rapports reçus ; down la met en panne.
type reportHook struct {
	hook notify.Hook
	got  atomic.Int32
	down atomic.Bool
	last atomic.Value
}

func newReportHook(t *testing.T) *reportHook {
	t.Helper()
	h := &reportHook{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.down.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		b, _ := io.ReadAll(r.Body)
		h.last.Store(string(b))
		h.got.Add(1)
	}))
	t.Cleanup(srv.Close)
	hooks, err := notify.ParseHooks("json:" + srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	h.hook = hooks[0]
	return h
}

var reportMonday = time.Date(2026, 12, 21, 10, 0, 0, 0, time.Local)

func TestReportTickSendsWeeklyAndOnRequest(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	d := newReportHook(t)
	c := &Collector{Store: st, Version: "test", Report: ReportConfig{On: true, Day: time.Monday, Hour: 9, Hooks: []notify.Hook{d.hook}}}
	mon := reportMonday

	c.reportTick(ctx, mon)
	if d.got.Load() != 0 {
		t.Fatal("le premier passage ne fait que noter la date")
	}
	c.reportTick(ctx, mon.AddDate(0, 0, 6)) // dimanche : pas encore le créneau
	if d.got.Load() != 0 {
		t.Fatal("pas avant le créneau")
	}
	next := mon.AddDate(0, 0, 7)
	c.reportTick(ctx, next)
	c.reportTick(ctx, next.Add(time.Hour))
	if d.got.Load() != 1 || !strings.Contains(d.last.Load().(string), `"report":true`) {
		t.Fatalf("un envoi par semaine : %d", d.got.Load())
	}
	if res, _ := st.Meta(ctx, store.MetaReportResult); !strings.Contains(res, "ok : 1 destination") {
		t.Errorf("résultat : %q", res)
	}

	// « Envoyer maintenant » : part tout de suite, sans décaler le prochain créneau.
	_ = st.SetMeta(ctx, store.MetaReportRequest, "x")
	c.reportTick(ctx, next.Add(2*time.Hour))
	if d.got.Load() != 2 {
		t.Fatal("la demande du dashboard doit partir")
	}
	if last, _ := st.Meta(ctx, reportLastKey(d.hook)); !store.ParseTime(last).Equal(next.UTC().Truncate(time.Second)) {
		t.Errorf("créneau décalé : %s", last)
	}

	// Désactivé : seul « Envoyer maintenant » envoie. Sans destination : le dire.
	c.Report.On = false
	c.reportTick(ctx, next.AddDate(0, 0, 7))
	c.Report.Hooks = nil
	_ = st.SetMeta(ctx, store.MetaReportRequest, "x")
	c.reportTick(ctx, next.AddDate(0, 0, 7))
	if d.got.Load() != 2 {
		t.Fatalf("%d envois", d.got.Load())
	}
	if res, _ := st.Meta(ctx, store.MetaReportResult); !strings.Contains(res, "aucune destination") {
		t.Errorf("résultat : %q", res)
	}
}

// Une destination en panne n'en fait pas renvoyer aux autres : seule elle est retentée, une
// fois par heure, et le rapport manqué est abandonné au créneau suivant.
func TestReportRetriesOnlyTheFailedDestination(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	ok, ko := newReportHook(t), newReportHook(t)
	ko.down.Store(true)
	c := &Collector{Store: st, Version: "test", Report: ReportConfig{On: true, Day: time.Monday, Hour: 9, Hooks: []notify.Hook{ok.hook, ko.hook}}}
	c.reportTick(ctx, reportMonday.AddDate(0, 0, -7)) // les deux destinations sont notées

	c.reportTick(ctx, reportMonday)
	if ok.got.Load() != 1 || ko.got.Load() != 0 {
		t.Fatalf("premier envoi : %d / %d", ok.got.Load(), ko.got.Load())
	}
	if res, _ := st.Meta(ctx, store.MetaReportResult); !strings.Contains(res, "échec : 1 destination(s) sur 2") {
		t.Errorf("résultat : %q", res)
	}
	c.reportTick(ctx, reportMonday.Add(10*time.Second))
	c.reportTick(ctx, reportMonday.Add(time.Hour))
	c.reportTick(ctx, reportMonday.Add(2*time.Hour))
	if ok.got.Load() != 1 {
		t.Fatalf("la destination servie a reçu %d rapports", ok.got.Load())
	}

	ko.down.Store(false)
	c.reportTick(ctx, reportMonday.Add(3*time.Hour))
	if ok.got.Load() != 1 || ko.got.Load() != 1 {
		t.Fatalf("seule la destination en panne est retentée : %d / %d", ok.got.Load(), ko.got.Load())
	}
	c.reportTick(ctx, reportMonday.Add(5*time.Hour))
	if ko.got.Load() != 1 {
		t.Fatal("une fois reçu, plus de nouvel essai")
	}

	// En panne toute une semaine : au créneau suivant, le rapport manqué est abandonné, et le dit.
	ko.down.Store(true)
	next := reportMonday.AddDate(0, 0, 7)
	c.reportTick(ctx, next)
	ko.down.Store(false)
	c.reportTick(ctx, next.AddDate(0, 0, 7))
	if res, _ := st.Meta(ctx, store.MetaReportResult); !strings.Contains(res, "rapport précédent abandonné pour 1 destination") {
		t.Errorf("résultat : %q", res)
	}
	if ok.got.Load() != 3 || ko.got.Load() != 2 {
		t.Fatalf("un rapport par semaine et par destination : %d / %d", ok.got.Load(), ko.got.Load())
	}
}
