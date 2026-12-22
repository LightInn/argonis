package web

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// Accès en lecture seule : une passkey de lecture montre l'état du parc à un collègue. Le
// serveur refuse tout le reste : les routes qu'elle ouvre sont listées ici, et toute route
// ajoutée plus tard lui est fermée tant qu'elle n'y est pas.
//
// Une passkey de lecture limitée à un dossier (un parc partagé entre clients ou équipes)
// n'ouvre que les routes inFolder : une page de toute la flotte (machines, intrusions, veille,
// historique, versions) lui est fermée, comme toute route non classée, et chaque route ouverte
// lit avec le dossier de la session imposé (byRole), quoi que demandent l'adresse ou les
// cookies ; TestFolderReaderSeesOnlyItsFolder les parcourt toutes.
var readerAccess = map[string]readLevel{
	"GET " + pathLogin:                inFolder,
	"GET " + pathBasic:                inFolder,
	"POST " + pathLogin + "/options":  inFolder,
	"POST " + pathLogin + "/verifier": inFolder,
	"POST /deconnexion":               inFolder,
	"GET /{$}":                        inFolder,
	"GET /projets":                    inFolder,
	"GET /projets/etat.md":            inFolder,
	"GET /projets/etat":               inFolder,
	"GET /projets/groupe":             inFolder,
	"GET /failles":                    inFolder,
	"GET /failles/export":             inFolder,
	"GET /veille":                     fleetOnly,
	"GET /historique":                 fleetOnly,
	"GET " + pathHistoryDetail:        fleetOnly,
	"GET " + pathHistoryExport:        fleetOnly,
	"GET " + pathTimeline:             inFolder,
	"GET /correctifs":                 inFolder,
	"GET " + pathGeste:                inFolder,
	"GET " + pathKind:                 inFolder,
	"GET /pre":                        fleetOnly,
	"GET /scene":                      fleetOnly,
	"GET /palette":                    inFolder,
	"GET /alertes":                    fleetOnly,
	"GET /findings":                   inFolder,
	"GET /status":                     fleetOnly,
	"GET /update":                     fleetOnly,
	"GET /bumps":                      fleetOnly,
	"GET /":                           inFolder,
	"GET /actions/open-pr/status":     fleetOnly,
	"GET " + pathRedeploy:             fleetOnly, // rend un fragment vide à une session de lecture
	"GET /actions/recheck/status":     fleetOnly,
	"GET /intrusions":                 fleetOnly,
	"GET /targets/{id}":               inFolder,
	"GET /vulns/{id}":                 inFolder,
}

// readLevel : ce qu'une route ouvre aux sessions de lecture.
type readLevel uint8

const (
	fleetOnly readLevel = iota + 1 // lecture seule de tout le parc
	inFolder                       // aussi à une lecture limitée à un dossier
)

// readerRoutes : les routes ouvertes en lecture ; folderReaderRoutes : celles ouvertes à une
// lecture limitée à un dossier.
var readerRoutes, folderReaderRoutes = readerSets()

func readerSets() (all, folder map[string]bool) {
	all, folder = map[string]bool{}, map[string]bool{}
	for p, l := range readerAccess {
		all[p] = true
		if l == inFolder {
			folder[p] = true
		}
	}
	return all, folder
}

// sessionFolder : le dossier auquel la session est limitée ("" : aucun).
func sessionFolder(ctx context.Context) string {
	if ws := sessionFrom(ctx); ws != nil && ws.Role == store.RoleReader {
		return ws.Folder
	}
	return ""
}

// knownFolder : folder est "" (tout le parc), store.NoFolder, ou un dossier des cibles présentes.
func (s *Server) knownFolder(ctx context.Context, folder string) (bool, error) {
	if folder == "" || folder == store.NoFolder {
		return true, nil
	}
	fs, err := s.Store.Folders(ctx, store.ScopeOf(ctx))
	for _, f := range fs {
		if f.Name == folder {
			return true, err
		}
	}
	return false, err
}

// readerCookie : marque, pour l'interface seulement, une session de lecture (boutons
// d'écriture masqués, bandeau). Le serveur ne la lit jamais : il décide par la session.
const readerCookie = "argonis_lecture"

// Valeurs du marqueur de lecture : aucun (administrateur), lecture seule, lecture limitée à un
// dossier (app.js masque en plus les pages de toute la flotte).
const (
	markNone     = ""
	markReadOnly = "1"
	markFolder   = "dossier"
)

// markReader pose ou retire le marqueur de lecture.
func markReader(w http.ResponseWriter, mark string) {
	// Lu par app.js, donc sans HttpOnly : il ne porte aucun droit, seulement l'affichage.
	c := &http.Cookie{Name: readerCookie, Value: mark, Path: "/", MaxAge: int(store.WebSessionMax.Seconds()), Secure: true, SameSite: http.SameSiteLaxMode} //nolint:gosec // G124 : marqueur d'affichage lu par le script, sans valeur de sécurité
	if mark == markNone {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

// reader dit si la requête vient d'une session ouverte par une passkey de lecture.
func reader(r *http.Request) bool {
	ws := sessionFrom(r.Context())
	return ws != nil && ws.Role == store.RoleReader
}

// byRole refuse à une session de lecture toute route qui ne lui est pas ouverte, et à une
// session limitée à un dossier toute route qui n'est pas dans folderReaderRoutes ; à celle-ci,
// le dossier est imposé.
func byRole(pattern string, next http.HandlerFunc) http.HandlerFunc {
	open, inFolder := readerRoutes[pattern], folderReaderRoutes[pattern]
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case sessionFolder(r.Context()) != "":
			if !inFolder {
				http.Error(w, "Accès limité à un dossier : cette page montre toute la flotte, ou agit.", http.StatusForbidden)
				return
			}
			r = r.WithContext(store.LimitTo(r.Context(), sessionFolder(r.Context())))
		case reader(r) && !open:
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
	folder := r.FormValue("dossier")
	if ok, err := s.knownFolder(r.Context(), folder); err != nil {
		s.fail(w, err)
		return
	} else if !ok {
		s.passkeysError(w, r, "Dossier inconnu : "+folder+". Les dossiers viennent des règles de Réglages › Flotte.")
		return
	}
	code, exp, err := s.Store.CreatePasskeyCodeScoped(r.Context(), store.PasskeyCodeTTL, store.RoleReader, folder)
	if err != nil {
		s.fail(w, err)
		return
	}
	slog.Info("invitation en lecture seule créée", "depuis", s.clientIP(r), "dossier", folder)
	d, err := s.passkeysData(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	d.Invite, d.InviteUntil, d.InviteFolder = code, exp.Local().Format(time.TimeOnly[:5]), folder
	// La passkey du collègue vaudra pour le domaine de cette page : l'invitation en donne l'adresse.
	d.InviteURL, d.InviteLocal = "https://"+r.Host+pathLogin, hostOnly(r.Host) == hostLocal
	if d.InviteLocal {
		d.InviteURL = "http://" + r.Host + pathLogin
	}
	s.render(w, "partials", "passkeys", d)
}
