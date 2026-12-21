package collector

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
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

// reportRetry : un rapport qui n'a pas pu partir est retenté au plus une fois par heure, et
// seulement vers les destinations qui ne l'ont pas reçu, jusqu'au créneau suivant.
const reportRetry = time.Hour

// reportTick envoie le rapport de la semaine à son heure, ou tout de suite quand le dashboard
// le demande. Chaque destination a sa date de dernier rapport (report_last:<id>) : une
// destination en panne n'en fait pas renvoyer aux autres. Une destination encore inconnue ne
// fait que noter la date : son premier rapport part au créneau suivant, pas au démarrage ni
// à son ajout.
func (c *Collector) reportTick(ctx context.Context, now time.Time) {
	req, _ := c.Store.TakeMeta(ctx, store.MetaReportRequest)
	due, abandoned := c.dueReports(ctx, now)
	if req == "" && len(due) == 0 {
		return
	}
	if len(due) > 0 {
		c.reportTried = now
	}
	to := due
	if req != "" {
		to = c.Report.Hooks
	}
	res := c.sendReport(ctx, now, to, len(due) > 0)
	if abandoned > 0 {
		res += " ; rapport précédent abandonné pour " + count(abandoned, "destination", "destinations")
	}
	_ = c.Store.SetMeta(ctx, store.MetaReportResult, now.UTC().Format(time.RFC3339)+"|"+res)
}

// dueReports : les destinations qui n'ont pas reçu le rapport de ce créneau, et combien
// n'avaient pas reçu le précédent (abandonné : celui-ci le remplace).
func (c *Collector) dueReports(ctx context.Context, now time.Time) (due []notify.Hook, abandoned int) {
	if !c.Report.On || now.Sub(c.reportTried) < reportRetry {
		return nil, 0
	}
	slot := ReportSlot(now, c.Report.Day, c.Report.Hour)
	for _, h := range c.Report.Hooks {
		last := store.ParseTime(mustMeta(ctx, c.Store, reportLastKey(h)))
		switch {
		case last.IsZero():
			_ = c.Store.SetMeta(ctx, reportLastKey(h), now.UTC().Format(time.RFC3339))
		case last.Before(slot):
			due = append(due, h)
			if last.Before(slot.AddDate(0, 0, -7)) {
				abandoned++
			}
		}
	}
	return due, abandoned
}

// sendReport envoie le rapport aux destinations données et rend le résultat à afficher.
// scheduled : un envoi à l'heure, noté par destination quand il réussit.
func (c *Collector) sendReport(ctx context.Context, now time.Time, hooks []notify.Hook, scheduled bool) string {
	if len(hooks) == 0 {
		return "échec : aucune destination : ajoutez-en une dans les réglages des alertes"
	}
	n := &notify.Notifier{Store: c.Store, Sender: notify.NewSender(c.Version)}
	reports := map[string]notify.Report{} // un rapport par dossier ("" : toute la flotte)
	var errs []string
	for _, h := range hooks {
		r, ok := reports[h.Folder]
		if !ok {
			var err error
			if r, err = notify.BuildReport(inFolder(ctx, h.Folder), c.Store, now, c.Report.Link, c.IntrusionEvery > 0); err != nil {
				slog.Warn("rapport de la semaine", "erreur", err)
				return "échec : " + err.Error()
			}
			reports[h.Folder] = r
		}
		if err := n.SendReport(ctx, h, r); err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if scheduled {
			_ = c.Store.SetMeta(ctx, reportLastKey(h), now.UTC().Format(time.RFC3339))
		}
	}
	if len(errs) > 0 {
		slog.Warn("rapport de la semaine", "erreur", strings.Join(errs, " ; "))
		return fmt.Sprintf("échec : %s sur %d (nouvel essai dans l'heure) : %s", count(len(errs), "destination", "destinations"), len(hooks), strings.Join(errs, " ; "))
	}
	return "ok : " + count(len(hooks), "destination", "destinations")
}

// inFolder restreint les lectures au dossier d'une destination ("" : toute la flotte).
func inFolder(ctx context.Context, folder string) context.Context {
	if folder == "" {
		return ctx
	}
	return store.WithFolder(ctx, folder)
}

// reportLastKey : la date du dernier rapport reçu par cette destination (son identifiant est
// une empreinte de l'adresse, sans le secret).
func reportLastKey(h notify.Hook) string { return store.MetaReportLast + ":" + h.ID() }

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

// count écrit « 1 destination », « 2 destinations » : jamais « destination(s) ».
func count(n int, one, many string) string {
	if n > 1 {
		return fmt.Sprintf("%d %s", n, many)
	}
	return fmt.Sprintf("%d %s", n, one)
}
