package collector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/LightInn/argonis/internal/notify"
	"github.com/LightInn/argonis/internal/store"
)

// ReportConfig : le rapport de la semaine (réglages alerts.report*), relu à chaque tour.
type ReportConfig struct {
	On    bool
	Day   time.Weekday
	Hour  int           // heure du serveur
	Hooks []notify.Hook // destination dédiée, sinon celles des alertes
	Link  string        // adresse du dashboard
}

// reportRetry : un rapport qui n'a pas pu partir est retenté au plus une fois par heure.
const reportRetry = time.Hour

// reportTick envoie le rapport de la semaine à son heure, ou tout de suite quand le dashboard
// le demande. Le premier passage sans rapport connu ne fait que noter la date : le premier
// rapport part au créneau suivant, pas au démarrage.
func (c *Collector) reportTick(ctx context.Context, now time.Time) {
	req, _ := c.Store.TakeMeta(ctx, store.MetaReportRequest)
	last := store.ParseTime(mustMeta(ctx, c.Store, store.MetaReportLast))
	due := false
	if c.Report.On {
		if last.IsZero() {
			_ = c.Store.SetMeta(ctx, store.MetaReportLast, now.UTC().Format(time.RFC3339))
		} else {
			due = last.Before(ReportSlot(now, c.Report.Day, c.Report.Hour)) && now.Sub(c.reportTried) >= reportRetry
		}
	}
	if req == "" && !due {
		return
	}
	if due {
		c.reportTried = now
	}
	err := c.sendReport(ctx, now)
	res := fmt.Sprintf("ok : %d destination(s)", len(c.Report.Hooks))
	switch {
	case err != nil:
		res = "échec : " + err.Error()
		slog.Warn("rapport de la semaine", "erreur", err)
	case due:
		_ = c.Store.SetMeta(ctx, store.MetaReportLast, now.UTC().Format(time.RFC3339))
	}
	_ = c.Store.SetMeta(ctx, store.MetaReportResult, now.UTC().Format(time.RFC3339)+"|"+res)
}

func (c *Collector) sendReport(ctx context.Context, now time.Time) error {
	if len(c.Report.Hooks) == 0 {
		return errors.New("aucune destination : ajoutez-en une dans les réglages des alertes")
	}
	r, err := notify.BuildReport(ctx, c.Store, now, c.Report.Link)
	if err != nil {
		return err
	}
	n := &notify.Notifier{Store: c.Store, Sender: notify.NewSender(c.Version)}
	return n.SendReport(ctx, c.Report.Hooks, r)
}

// ReportSlot : le dernier créneau d'envoi (jour et heure) passé à now.
func ReportSlot(now time.Time, day time.Weekday, hour int) time.Time {
	at := time.Date(now.Year(), now.Month(), now.Day(), hour, 0, 0, 0, now.Location())
	at = at.AddDate(0, 0, -((int(now.Weekday()) - int(day) + 7) % 7))
	if at.After(now) {
		at = at.AddDate(0, 0, -7)
	}
	return at
}

func mustMeta(ctx context.Context, st *store.Store, key string) string {
	v, _ := st.Meta(ctx, key)
	return v
}
