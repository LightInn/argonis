package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/web"
	"github.com/LightInn/argonis/internal/where"
)

// argonis status : une ligne par service du principal (collecteur, dashboard) et une pour la
// base, sans rien écrire. Le collecteur publie un signe de vie dans la base chaque minute ; le
// dashboard répond à /healthz sans lire la base (version et âge des constats en en-têtes).
// Code 1 si un service ne répond pas. Suit une ligne par source lue à la dernière analyse
// (Docker, Kubernetes, Incus, Coolify…) : ce qu'elle a donné, ou pourquoi elle n'a rien donné ;
// une source muette ne change pas le code de sortie (le service, lui, marche).

// statusSilentAfter : au-delà, le collecteur est muet (il publie chaque minute).
const statusSilentAfter = 3 * time.Minute

// statusTimeout borne chaque vérification : la commande répond même base ou service bloqués.
const statusTimeout = 3 * time.Second

func runStatus(ctx context.Context, _ []string) error {
	if isSecondary() {
		return runSecondary(ctx, []string{"status"})
	}
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	lines, ok := statusLines(ctx, cfg, time.Now(), localClient(statusTimeout))
	printStatus(os.Stdout, lines)
	if !ok {
		return exitCodeError(1)
	}
	return nil
}

// statusLine : un service et ce qu'on en sait, en colonnes.
type statusLine struct {
	name, state, version, detail, base string
	ok                                 bool
}

func printStatus(w io.Writer, lines []statusLine) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, l := range lines {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", l.name, l.state, cmpOr(l.version, "-"), l.detail, l.base)
	}
	_ = tw.Flush()
}

func cmpOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// statusLines interroge la base puis le dashboard ; ok : tout répond.
func statusLines(ctx context.Context, cfg config.Config, now time.Time, hc *http.Client) ([]statusLine, bool) {
	base, collector, sources := statusBase(ctx, cfg.DBPath, now, cfg.Place)
	dashboard := statusWeb(ctx, cfg.Listen, now, hc)
	lines := make([]statusLine, 0, 3+len(sources))
	lines = append(lines, collector, dashboard, base)
	ok := collector.ok && dashboard.ok && base.ok
	return append(lines, sources...), ok
}

// statusBase ouvre la base en lecture seule et en tire la ligne du collecteur. place : où tourne
// Argonis, pour dire comment relancer la commande avec les droits qu'il faut.
func statusBase(ctx context.Context, path string, now time.Time, place where.Place) (base, collector statusLine, sources []statusLine) {
	base = statusLine{name: "base", detail: path}
	collector = statusLine{name: "collecteur", state: "inconnu", base: "base injoignable"}
	ctx, cancel := context.WithTimeout(ctx, statusTimeout)
	defer cancel()
	t0 := time.Now()
	st, err := store.OpenReadOnly(ctx, path)
	if err == nil {
		defer func() { _ = st.Close() }()
		_, err = st.DataGeneration(ctx)
	}
	if err != nil {
		base.state = "injoignable"
		base.base = shortErr(err)
		if os.IsPermission(err) || strings.Contains(err.Error(), "permission") {
			base.base += " (lancez " + place.Argonis("status") + ")"
		}
		return base, collector, nil
	}
	base.state, base.ok = "joignable", true
	base.base = fmt.Sprintf("lue en %d ms", time.Since(t0).Milliseconds())
	return base, collectorStatus(ctx, st, now), sourceLines(ctx, st, now)
}

// sourceLines : une ligne par source de la dernière analyse de chaque machine.
func sourceLines(ctx context.Context, st *store.Store, now time.Time) []statusLine {
	ss, err := st.ScanSources(ctx, store.WholeFleet)
	if err != nil {
		return nil
	}
	out := make([]statusLine, 0, len(ss))
	for _, s := range ss {
		l := statusLine{name: "source", state: "lue", detail: s.Line(), ok: true}
		switch {
		case s.Failing():
			l.state, l.detail = "non lue", s.Label()+" : "+s.Cause()
			l.base = "en échec depuis " + ago(now.Sub(s.Since))
			if s.Failures > 1 {
				l.base += " (" + strconv.Itoa(s.Failures) + " analyses)"
			}
		case s.Unread > 0:
			l.state = "lue en partie"
		}
		out = append(out, l)
	}
	return out
}

// collectorStatus : le signe de vie et la dernière analyse.
func collectorStatus(ctx context.Context, st *store.Store, now time.Time) statusLine {
	l := statusLine{name: "collecteur"}
	alive, _ := st.Meta(ctx, store.MetaCollectorAlive)
	version, at, _ := strings.Cut(alive, "|")
	seen := store.ParseTime(at)
	switch {
	case seen.IsZero():
		l.state = "aucun signe de vie"
		l.base = "jamais écrite par ce collecteur (version antérieure ou arrêté)"
	case now.Sub(seen) > statusSilentAfter:
		l.state = "muet depuis " + ago(now.Sub(seen))
		l.version = version
		l.base = "base écrite il y a " + ago(now.Sub(seen))
	default:
		l.state, l.ok, l.version = "en marche", true, version
		l.base = "base écrite il y a " + ago(now.Sub(seen))
	}
	l.detail = lastScan(ctx, st, now)
	return l
}

// lastScan : la dernière analyse en une expression.
func lastScan(ctx context.Context, st *store.Store, now time.Time) string {
	scans, err := st.Scans(ctx, store.WholeFleet, 1)
	if err != nil || len(scans) == 0 {
		return "aucune analyse"
	}
	sc := scans[0]
	kind := "complète"
	switch sc.Kind {
	case "match":
		kind = "rapprochement"
	case "target":
		kind = "de revérification d'un geste"
	}
	switch sc.Status {
	case "running":
		d := "analyse " + kind + " en cours depuis " + ago(now.Sub(sc.StartedAt))
		if sc.Phase != "" {
			d += " (" + sc.Phase + ")"
		}
		return d
	case "ok":
		return "dernière analyse " + kind + " réussie il y a " + ago(now.Sub(sc.FinishedAt))
	case store.ScanInterrupted:
		return "dernière analyse " + kind + " interrompue par l'arrêt du collecteur il y a " + ago(now.Sub(sc.FinishedAt)) + ", reprise au redémarrage"
	}
	return "dernière analyse " + kind + " en échec il y a " + ago(now.Sub(sc.FinishedAt)) + " : " + clipStatus(sc.Message, 80)
}

// statusWeb appelle /healthz du dashboard.
func statusWeb(ctx context.Context, listen string, now time.Time, hc *http.Client) statusLine {
	l := statusLine{name: "dashboard", state: "injoignable"}
	u := "http://" + localAddr(listen) + "/healthz"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		l.detail = shortErr(err)
		return l
	}
	t0 := time.Now()
	resp, err := hc.Do(req)
	if err != nil {
		if ue, ok := errors.AsType[*url.Error](err); ok {
			err = ue.Err // l'adresse est déjà dite
		}
		l.detail = u + " : " + shortErr(err)
		return l
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		l.detail = fmt.Sprintf("%s : code %d", u, resp.StatusCode)
		return l
	}
	l.state, l.ok = "en marche", true
	l.version = resp.Header.Get("X-Argonis-Version")
	l.detail = fmt.Sprintf("/healthz en %d ms", time.Since(t0).Milliseconds())
	// Base pas encore ouverte : le processus répond, mais aucune page. Une cause (base tenue
	// longtemps, droits, dossier) fait de la ligne un échec : le dashboard est inutilisable.
	switch state, cause := resp.Header.Get("X-Argonis-State"), resp.Header.Get("X-Argonis-Cause"); {
	case state == web.StateFailed:
		l.state, l.ok, l.base = "base inaccessible", false, cause
	case state == web.StateOpening && cause != "":
		l.state, l.ok, l.base = "attend la base", false, cause
	case state == web.StateOpening:
		l.base = "base en cours d'ouverture"
	}
	if l.base != "" {
		return l
	}
	if at := store.ParseTime(resp.Header.Get("X-Argonis-Snapshot")); !at.IsZero() {
		l.base = "constats calculés il y a " + ago(now.Sub(at))
	} else {
		l.base = "premier calcul des constats en cours"
	}
	return l
}

// localAddr : l'adresse d'écoute vue de cette machine (« :8484 », « 0.0.0.0:8484 » : boucle locale).
// localClient : un client pour les services de cette machine, sans le proxy de
// l'environnement (HTTP_PROXY, chargé avec les fichiers d'environnement) : une adresse
// d'écoute hors boucle locale passerait sinon par lui.
func localClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: nil}}
}

func localAddr(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return listen
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	return net.JoinHostPort(host, port)
}

// ago : une durée lisible, arrondie à l'unité qui compte.
func ago(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s", max(int(d.Seconds()), 0))
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h", int(d.Hours()))
	}
	return fmt.Sprintf("%d j", int(d.Hours()/24))
}

func shortErr(err error) string { return clipStatus(err.Error(), 120) }

func clipStatus(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
