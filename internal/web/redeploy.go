package web

import (
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
)

// Redéployer dans Coolify depuis un geste : le bouton n'existe que si le réglage est activé
// et le jeton de redéploiement renseigné, jamais pour une session de lecture. Le web dépose la
// demande ; le collecteur, seul à détenir le jeton, l'exécute et range le résultat, qui
// s'affiche ici (et au journal de Réglages → Connecteurs).

// pathRedeploy : le fragment (GET) et la demande (POST).
const pathRedeploy = "/actions/redeploy"

// redeployJournal : les demandes montrées au journal de Réglages → Connecteurs.
const redeployJournal = 20

// redeployWait : une demande que le collecteur n'a pas prise dans ce délai ne le sera sans
// doute pas (collecteur arrêté) : on le dit, en attendant qu'elle expire.
const redeployWait = 2 * time.Minute

// redeployView : le bouton d'une ressource et l'issue de sa dernière demande.
type redeployView struct {
	Action, UUID, Name string
	Rebuild            bool
	Last               *store.Redeploy
	Stale              bool   // la dernière demande attend le collecteur depuis plus de redeployWait
	Expired            bool   // … depuis plus de store.RedeployExpire : elle ne partira plus
	Error              string // demande refusée à l'instant
}

// Busy : une demande attend le collecteur ou Coolify (pas de second bouton).
func (v redeployView) Busy() bool { return v.Last != nil && v.Last.Active() && !v.Expired }

// URL : l'adresse du fragment, sondée tant qu'une demande est en cours.
func (v redeployView) URL() string {
	return pathRedeploy + "?" + url.Values{"action": {v.Action}, "uuid": {v.UUID}}.Encode()
}

// redeployURL : l'adresse du fragment d'une ressource, pour la ligne du geste.
func redeployURL(action, uuid string) string {
	return redeployView{Action: action, UUID: uuid}.URL()
}

// redeployOn dit si le bouton peut être proposé à cette requête.
func (s *Server) redeployOn(r *http.Request) (bool, error) {
	if reader(r) {
		return false, nil
	}
	cur, _, err := settings.Snapshot(r.Context(), s.Store, s.Fallback)
	if err != nil {
		return false, err
	}
	on, _ := settings.CoolifyDeployStatus(cur)
	return on, nil
}

// redeployFragment rend le bouton d'une ressource d'un geste, ou rien quand le redéploiement
// est désactivé, la session en lecture seule ou la ressource inconnue.
func (s *Server) redeployFragment(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	v, ok, err := s.redeployView(r, q.Get("action"), q.Get("uuid"))
	if err != nil {
		s.fail(w, err)
		return
	}
	if !ok {
		w.WriteHeader(http.StatusOK) // rien à proposer : le fragment disparaît
		return
	}
	s.render(w, "partials", "redeploy", v)
}

// redeployView lit la ressource et sa dernière demande ; ok est faux s'il n'y a rien à montrer.
func (s *Server) redeployView(r *http.Request, action, uuid string) (redeployView, bool, error) {
	on, err := s.redeployOn(r)
	if err != nil || !on {
		return redeployView{}, false, err
	}
	res, found, err := s.Store.CoolifyResource(r.Context(), uuid)
	if err != nil || !found {
		return redeployView{}, false, err
	}
	if _, known := s.who(r); !known {
		// Dashboard ouvert sans connexion (boucle locale) : quiconque est sur la machine agirait
		// sur la production, et le journal ne saurait pas dire qui.
		return redeployView{Action: action, UUID: uuid, Error: noIdentity}, true, nil
	}
	v := redeployView{Action: action, UUID: uuid, Name: res.Name, Rebuild: store.ActionKind(action) == store.ActRebuild}
	last, found, err := s.Store.LastRedeploy(r.Context(), uuid)
	if err != nil {
		return redeployView{}, false, err
	}
	if found {
		v.Last = &last
		v.Stale = last.State == store.RedeployPending && time.Since(last.At) > redeployWait
		v.Expired = last.Expired(time.Now())
	}
	return v, true, nil
}

// redeploy dépose la demande de redéploiement d'une ressource d'un geste.
func (s *Server) redeploy(w http.ResponseWriter, r *http.Request) {
	if !guard(w, r) {
		return
	}
	action, uuid := r.FormValue("action"), r.FormValue("uuid")
	v, ok, err := s.redeployView(r, action, uuid)
	switch {
	case err != nil:
		s.fail(w, err)
		return
	case !ok:
		cur, _, err := settings.Snapshot(r.Context(), s.Store, s.Fallback)
		if err != nil {
			s.fail(w, err)
			return
		}
		_, why := settings.CoolifyDeployStatus(cur)
		if why == "" {
			why = "ressource Coolify introuvable : rechargez la page"
		}
		s.render(w, "partials", "redeploy", redeployView{Action: action, UUID: uuid, Error: "Impossible : " + why + "."})
		return
	}
	who, known := s.who(r)
	if !known {
		s.render(w, "partials", "redeploy", v) // v.Error : noIdentity
		return
	}
	d, err := s.Store.RequestRedeploy(r.Context(), action, uuid, who)
	switch {
	case errors.Is(err, store.ErrRedeployNotFound), errors.Is(err, store.ErrRedeployBusy):
		v.Error = err.Error()
	case err != nil:
		s.fail(w, err)
		return
	default:
		v.Last, v.Stale, v.Expired = &d, false, false
	}
	s.render(w, "partials", "redeploy", v)
}

// noIdentity : le dashboard est ouvert sans connexion.
const noIdentity = "Pour redéployer depuis Argonis, configurez un mot de passe ou une passkey (Réglages, Accès) : sans connexion, le dashboard ne sait pas qui le demande."

// who : qui fait la demande, pour le journal (passkey nommée ou mot de passe, et l'adresse) ;
// known est faux pour un dashboard ouvert sans connexion.
func (s *Server) who(r *http.Request) (by string, known bool) {
	switch ws := sessionFrom(r.Context()); {
	case ws != nil && ws.Method == store.SessionPasskey:
		by = "passkey « " + s.passkeyName(r, ws.PasskeyID) + " »"
	case ws != nil:
		by = "mot de passe"
	case byBasic(r):
		by = "mot de passe (HTTP Basic)"
	default:
		return "", false
	}
	if ip := s.clientIP(r); ip != "" {
		by += " depuis " + ip
	}
	return by, true
}

func (s *Server) passkeyName(r *http.Request, id string) string {
	ps, err := s.Store.Passkeys(r.Context())
	if err == nil {
		for _, p := range ps {
			if p.ID == id {
				return p.Name
			}
		}
	}
	return id
}
