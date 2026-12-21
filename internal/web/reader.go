package web

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// Accès en lecture seule : une passkey de lecture montre l'état du parc à un collègue. Le
// serveur refuse tout le reste : les routes qu'elle ouvre sont listées ici, et toute route
// ajoutée plus tard lui est fermée tant qu'elle n'y est pas.
var readerRoutes = map[string]bool{
	"GET " + pathLogin:                true,
	"GET " + pathBasic:                true,
	"POST " + pathLogin + "/options":  true,
	"POST " + pathLogin + "/verifier": true,
	"POST /deconnexion":               true,
	"GET /{$}":                        true,
	"GET /projets":                    true,
	"GET /projets/etat.md":            true,
	"GET /projets/etat":               true,
	"GET /projets/groupe":             true,
	"GET /failles":                    true,
	"GET /failles/export":             true,
	"GET /veille":                     true,
	"GET /historique":                 true,
	"GET /correctifs":                 true,
	"GET " + pathGeste:                true,
	"GET " + pathKind:                 true,
	"GET /pre":                        true,
	"GET /scene":                      true,
	"GET /palette":                    true,
	"GET /alertes":                    true,
	"GET /findings":                   true,
	"GET /status":                     true,
	"GET /update":                     true,
	"GET /bumps":                      true,
	"GET /":                           true,
	"GET /actions/open-pr/status":     true,
	"GET " + pathRedeploy:             true, // rend un fragment vide à une session de lecture
	"GET /actions/recheck/status":     true,
	"GET /intrusions":                 true,
	"GET /targets/{id}":               true,
	"GET /vulns/{id}":                 true,
}

// readerCookie : marque, pour l'interface seulement, une session de lecture (boutons
// d'écriture masqués, bandeau). Le serveur ne la lit jamais : il décide par la session.
const readerCookie = "argonis_lecture"

// markReader pose ou retire le marqueur de lecture.
func markReader(w http.ResponseWriter, on bool) {
	// Lu par app.js, donc sans HttpOnly : il ne porte aucun droit, seulement l'affichage.
	c := &http.Cookie{Name: readerCookie, Value: "1", Path: "/", MaxAge: int(store.WebSessionMax.Seconds()), Secure: true, SameSite: http.SameSiteLaxMode} //nolint:gosec // G124 : marqueur d'affichage lu par le script, sans valeur de sécurité
	if !on {
		c.Value, c.MaxAge = "", -1
	}
	http.SetCookie(w, c)
}

// reader dit si la requête vient d'une session ouverte par une passkey de lecture.
func reader(r *http.Request) bool {
	ws := sessionFrom(r.Context())
	return ws != nil && ws.Role == store.RoleReader
}

// byRole refuse à une session de lecture toute route qui ne lui est pas ouverte.
func byRole(pattern string, next http.HandlerFunc) http.HandlerFunc {
	if readerRoutes[pattern] {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if reader(r) {
			http.Error(w, "Accès en lecture seule : action réservée à l'administrateur.", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

// inviteReader crée un code d'invitation en lecture seule, valable 15 min : le collègue
// l'utilise sur la page de connexion pour enregistrer sa passkey. Réservé à une session ouverte
// par passkey d'administration, comme la révocation.
func (s *Server) inviteReader(w http.ResponseWriter, r *http.Request) {
	if !guard(w, r) {
		return
	}
	if !byPasskey(r) {
		s.passkeysError(w, r, "Inviter en lecture seule demande une session ouverte par passkey (ou, sur le serveur : sudo argonis passkey add --lecture).")
		return
	}
	code, exp, err := s.Store.CreatePasskeyCodeFor(r.Context(), store.PasskeyCodeTTL, store.RoleReader)
	if err != nil {
		s.fail(w, err)
		return
	}
	slog.Info("invitation en lecture seule créée", "depuis", s.clientIP(r))
	d, err := s.passkeysData(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	d.Invite, d.InviteUntil = code, exp.Local().Format(time.TimeOnly[:5])
	// La passkey du collègue vaudra pour le domaine de cette page : l'invitation en donne l'adresse.
	d.InviteURL, d.InviteLocal = "https://"+r.Host+pathLogin, hostOnly(r.Host) == hostLocal
	if d.InviteLocal {
		d.InviteURL = "http://" + r.Host + pathLogin
	}
	s.render(w, "partials", "passkeys", d)
}
