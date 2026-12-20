package web

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/LightInn/argonis/internal/netlimit"
	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
)

// Journal des accès : écrit à l'ouverture d'une session, à un échec, à l'ajout ou à la
// révocation d'une passkey ; jamais à chaque requête.

// Façons de se présenter, dans le journal.
const (
	viaPasskey  = "passkey"
	viaPassword = "password"
	viaCode     = "code"
)

// basicEvery : une connexion HTTP Basic (le mot de passe est présenté à chaque requête) n'est
// notée qu'une fois par adresse dans cet intervalle ; maxBasicSeen borne la mémoire.
const (
	basicEvery   = 12 * time.Hour
	maxBasicSeen = 1024
)

// Débit des échecs écrits au journal : failLogBurst d'affilée, puis failLogRate par seconde, toutes
// adresses confondues. Au-delà, ils sont comptés en mémoire (adresses par /64, au plus
// maxTracked) et écrits en une ligne regroupée dès que le débit le permet ou à la connexion
// suivante : beaucoup d'adresses ne font pas écrire la base à chaque essai.
const (
	failLogRate  = 1.0
	failLogBurst = 10.0
)

// failLog : le seau des écritures d'échecs, et ce qui attend d'être écrit en regroupé.
type failLog struct {
	tokens  float64
	at      time.Time
	dropped int
	addrs   map[string]struct{}
}

// takeFailLog dit si un échec de ip s'écrit maintenant ; sinon il est compté. grouped et addrs : une
// ligne regroupée à écrire avant lui (0 : aucune).
func (a *authState) takeFailLog(ip string, now time.Time) (write bool, grouped, addrs int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f := &a.failLog
	if f.at.IsZero() {
		f.tokens = failLogBurst
	} else {
		f.tokens = min(failLogBurst, f.tokens+now.Sub(f.at).Seconds()*failLogRate)
	}
	f.at = now
	if f.tokens < 1 {
		f.dropped++
		if f.addrs == nil {
			f.addrs = map[string]struct{}{}
		}
		if len(f.addrs) < maxTracked {
			f.addrs[netlimit.Key(ip)] = struct{}{}
		}
		return false, 0, 0
	}
	f.tokens--
	if f.dropped > 0 && f.tokens >= 1 {
		f.tokens--
		grouped, addrs = f.dropped, len(f.addrs)
		f.dropped, f.addrs = 0, nil
	}
	return true, grouped, addrs
}

// takeGrouped vide les échecs en attente, pour les écrire (à une connexion réussie).
func (a *authState) takeGrouped() (grouped, addrs int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	grouped, addrs = a.failLog.dropped, len(a.failLog.addrs)
	a.failLog.dropped, a.failLog.addrs = 0, nil
	return grouped, addrs
}

// logGrouped écrit une ligne d'échecs regroupés.
func (s *Server) logGrouped(ctx context.Context, n, addrs int) {
	if n == 0 {
		return
	}
	e := store.AccessEvent{Kind: store.AccessFailed, Method: store.AccessGrouped, Count: n, Addr: fmt.Sprintf("%d adresse(s)", addrs)}
	if err := s.Store.LogAccess(context.WithoutCancel(ctx), e, ""); err != nil {
		slog.Warn("journal des accès non écrit", "événement", "échecs regroupés", "erreur", err)
	}
}

// logAccess ajoute un événement au journal, depuis l'adresse du client. Une écriture ratée ne
// bloque pas la connexion.
func (s *Server) logAccess(r *http.Request, e store.AccessEvent) {
	e.Addr = s.clientIP(r)
	key := ""
	if e.Kind == store.AccessLogin {
		key = netlimit.Key(e.Addr) // une adresse IPv6 compte pour son /64
	}
	if err := s.Store.LogAccess(context.WithoutCancel(r.Context()), e, key); err != nil {
		slog.Warn("journal des accès non écrit", "événement", e.Kind, "erreur", err)
	}
}

// failed compte un échec pour la limite des tentatives et le note au journal.
func (s *Server) failed(r *http.Request, method string) {
	ip := s.clientIP(r)
	s.auth.fail(ip)
	write, grouped, addrs := s.auth.takeFailLog(ip, time.Now())
	s.logGrouped(r.Context(), grouped, addrs)
	if write {
		s.logAccess(r, store.AccessEvent{Kind: store.AccessFailed, Method: method})
	}
}

// loggedIn note une ouverture de session ; key est la passkey utilisée (nil : mot de passe).
func (s *Server) loggedIn(r *http.Request, method string, key *store.Passkey) {
	n, addrs := s.auth.takeGrouped()
	s.logGrouped(r.Context(), n, addrs)
	e := store.AccessEvent{Kind: store.AccessLogin, Method: method}
	if key != nil {
		e.Who, e.Role = key.Name, key.Role
	}
	s.logAccess(r, e)
}

// basicSeen note une connexion HTTP Basic, une fois par adresse et par basicEvery.
func (s *Server) basicSeen(r *http.Request) {
	ip, now := s.clientIP(r), time.Now()
	s.auth.mu.Lock()
	if s.auth.basic == nil || len(s.auth.basic) >= maxBasicSeen {
		s.auth.basic = map[string]time.Time{}
	}
	last, seen := s.auth.basic[ip]
	if !seen || now.Sub(last) >= basicEvery {
		s.auth.basic[ip] = now
	}
	s.auth.mu.Unlock()
	if !seen || now.Sub(last) >= basicEvery {
		s.loggedIn(r, viaPassword, nil)
	}
}

// hasAlertHooks dit si une destination d'alerte existe, en base ou dans l'environnement du
// collecteur (vue qu'il publie). Dans le doute (réglages illisibles), il répond oui : la page
// ne promet ni ne dément rien de faux sur un détail.
func (s *Server) hasAlertHooks(ctx context.Context) bool {
	cur, _, err := settings.Snapshot(ctx, s.Store, s.Fallback)
	if err != nil {
		return true
	}
	for _, f := range cur {
		if f.Key == "alerts.webhooks" {
			return f.Set
		}
	}
	return false
}
