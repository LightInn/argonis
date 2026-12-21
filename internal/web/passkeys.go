package web

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/LightInn/argonis/internal/store"
)

// Cérémonies WebAuthn : le navigateur demande des options (un défi), fait signer
// l'authentificateur, puis renvoie la réponse. Le défi reste côté serveur, en mémoire,
// le temps de la cérémonie.

// msgBadCode : la réponse à un code d'enregistrement refusé.
const msgBadCode = "Code invalide, expiré ou déjà utilisé. Émettez-en un sur le serveur : sudo argonis passkey add"

const (
	ceremonyTTL        = 5 * time.Minute
	maxCeremonies      = 256
	maxCeremoniesPerIP = 4
	kindRegister       = "register"
	kindLogin          = "login"
	maxPasskeyName     = 60
	maxCeremonyBytes   = 64 << 10
)

// ceremony est une cérémonie commencée, en attente de la réponse du navigateur.
type ceremony struct {
	kind    string
	rpID    string
	from    string // adresse du demandeur, regroupée comme pour la limite des tentatives
	code    string // code d'enregistrement présenté, consommé à la fin ("" : session par passkey)
	session webauthn.SessionData
	expires time.Time
}

// put garde une cérémonie et renvoie son identifiant.
func (a *authState) put(c ceremony) (string, error) {
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := base64.RawURLEncoding.EncodeToString(b)
	c.expires = time.Now().Add(ceremonyTTL)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ceremonies == nil {
		a.ceremonies = map[string]ceremony{}
	}
	for k, old := range a.ceremonies {
		if time.Now().After(old.expires) {
			delete(a.ceremonies, k)
		}
	}
	// Une adresse garde au plus maxCeremoniesPerIP cérémonies : sa plus ancienne cède la
	// place. Une rafale d'une même adresse (ou d'un même /64) n'évince donc que les siennes.
	// Plein : cède la place la plus ancienne de l'adresse qui en tient le plus, pour qu'une
	// rafale venue de nombreux /64 n'évince pas la connexion en cours du propriétaire.
	if !a.oldest(func(o ceremony) bool { return o.from == c.from }, maxCeremoniesPerIP) && len(a.ceremonies) >= maxCeremonies {
		busiest := a.busiest()
		a.oldest(func(o ceremony) bool { return o.from == busiest }, 1)
	}
	a.ceremonies[id] = c
	return id, nil
}

// oldest retire la plus ancienne des cérémonies retenues par keep quand elles sont au moins
// limit (sous a.mu), et dit s'il l'a fait.
func (a *authState) oldest(keep func(ceremony) bool, limit int) bool {
	n, first := 0, ""
	for k, o := range a.ceremonies {
		if !keep(o) {
			continue
		}
		n++
		if first == "" || o.expires.Before(a.ceremonies[first].expires) {
			first = k
		}
	}
	if n < limit {
		return false
	}
	delete(a.ceremonies, first)
	return true
}

// busiest renvoie l'adresse qui tient le plus de cérémonies (sous a.mu).
func (a *authState) busiest() string {
	per := map[string]int{}
	top := ""
	for _, o := range a.ceremonies {
		per[o.from]++
		if per[o.from] > per[top] {
			top = o.from
		}
	}
	return top
}

// take reprend une cérémonie, qui ne sert qu'une fois.
func (a *authState) take(id, kind string) (ceremony, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, ok := a.ceremonies[id]
	delete(a.ceremonies, id)
	return c, ok && c.kind == kind && time.Now().Before(c.expires)
}

// passkeyUser : l'unique compte du dashboard, avec les passkeys d'un domaine.
type passkeyUser struct{ creds []webauthn.Credential }

func (passkeyUser) WebAuthnID() []byte                           { return []byte("argonis") }
func (passkeyUser) WebAuthnName() string                         { return "argonis" }
func (passkeyUser) WebAuthnDisplayName() string                  { return "Argonis" }
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// webauthnFor prépare WebAuthn pour le domaine de la requête, avec ses passkeys.
func (s *Server) webauthnFor(r *http.Request) (*webauthn.WebAuthn, relyingParty, []store.Passkey, passkeyUser, error) {
	var u passkeyUser
	rp, err := s.relyingPartyOf(r)
	if err != nil {
		return nil, rp, nil, u, err
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID: rp.ID, RPDisplayName: "Argonis", RPOrigins: rp.Origins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationRequired,
		},
	})
	if err != nil {
		return nil, rp, nil, u, rpError{"Adresse du dashboard inutilisable pour les passkeys (" + rp.ID + ") : " + err.Error()}
	}
	all, err := s.Store.Passkeys(r.Context())
	if err != nil {
		return nil, rp, nil, u, err
	}
	var keys []store.Passkey
	for _, p := range all {
		var c webauthn.Credential
		if p.RPID != rp.ID || json.Unmarshal(p.Credential, &c) != nil {
			continue
		}
		keys = append(keys, p)
		u.creds = append(u.creds, c)
	}
	return wa, rp, keys, u, nil
}

func jsonError(w http.ResponseWriter, code int, msg string) {
	replyJSON(w, code, map[string]string{"error": msg})
}

// replyJSON envoie une réponse JSON avec son code.
func replyJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Debug("réponse JSON", "erreur", err)
	}
}

// readJSON lit le corps d'une requête de cérémonie.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxCeremonyBytes))
	if err != nil || (len(bytes.TrimSpace(b)) > 0 && json.Unmarshal(b, v) != nil) {
		jsonError(w, http.StatusBadRequest, "Requête illisible.")
		return false
	}
	return true
}

// ceremonyFail répond à une erreur de préparation : adresse inutilisable (409) ou panne.
func (s *Server) ceremonyFail(w http.ResponseWriter, err error) {
	var rpe rpError
	if errors.As(err, &rpe) {
		jsonError(w, http.StatusConflict, s.Place.Say(rpe.msg))
		return
	}
	slog.Error("passkeys", "erreur", err)
	jsonError(w, http.StatusInternalServerError, "Erreur interne.")
}

// cleanName garde un nom de passkey court et affichable.
func cleanName(name string) string {
	name = strings.Join(strings.FieldsFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }), " ")
	if r := []rune(name); len(r) > maxPasskeyName {
		name = string(r[:maxPasskeyName])
	}
	if name == "" {
		return "Passkey du " + time.Now().Format("02/01/2006")
	}
	return name
}

// codeOK vérifie un code d'enregistrement sans le consommer, ou répond lui-même.
func (s *Server) codeOK(w http.ResponseWriter, r *http.Request, code string) bool {
	if s.tooMany(w, r) {
		return false
	}
	ok, err := s.Store.PasskeyCodeValid(r.Context(), code)
	if err != nil {
		s.ceremonyFail(w, err)
		return false
	}
	if !ok {
		s.failed(r, viaCode)
		jsonError(w, http.StatusForbidden, s.Place.Say(msgBadCode))
	}
	return ok
}

// passkeyOptions commence l'enregistrement d'une passkey : il faut une session ouverte par
// passkey, ou un code à usage unique émis sur le serveur.
func (s *Server) passkeyOptions(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code string `json:"code"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if byPasskey(r) {
		in.Code = ""
	} else if !s.codeOK(w, r, in.Code) {
		return
	}
	wa, rp, _, user, err := s.webauthnFor(r)
	if err != nil {
		s.ceremonyFail(w, err)
		return
	}
	creation, session, err := wa.BeginRegistration(user, webauthn.WithExclusions(webauthn.Credentials(user.creds).CredentialDescriptors()))
	if err != nil {
		s.ceremonyFail(w, err)
		return
	}
	id, err := s.auth.put(ceremony{kind: kindRegister, from: limitKey(s.clientIP(r)), rpID: rp.ID, code: in.Code, session: *session})
	if err != nil {
		s.ceremonyFail(w, err)
		return
	}
	replyJSON(w, http.StatusOK, map[string]any{"id": id, "publicKey": creation.Response})
}

// verifyAttestation vérifie la réponse de l'authentificateur à une demande d'enregistrement
// et renvoie l'enregistrement WebAuthn à garder (JSON) et l'identifiant de la clé.
func (s *Server) verifyAttestation(r *http.Request, c ceremony, raw json.RawMessage) (relyingParty, []byte, string, error) {
	wa, rp, _, user, err := s.webauthnFor(r)
	if err != nil {
		return rp, nil, "", err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(raw)
	if err != nil {
		return rp, nil, "", err
	}
	if rp.ID != c.rpID {
		return rp, nil, "", errors.New("domaine différent de celui de la demande")
	}
	cred, err := wa.CreateCredential(user, c.session, parsed)
	if err != nil {
		return rp, nil, "", err
	}
	blob, _ := json.Marshal(cred)
	return rp, blob, base64.RawURLEncoding.EncodeToString(cred.ID), nil
}

// passkeyVerify termine l'enregistrement : la réponse de l'authentificateur est vérifiée, le
// code consommé, et un visiteur sans session est connecté avec sa nouvelle passkey.
func (s *Server) passkeyVerify(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID         string          `json:"id"`
		Name       string          `json:"name"`
		Credential json.RawMessage `json:"credential"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	c, ok := s.auth.take(in.ID, kindRegister)
	if !ok {
		jsonError(w, http.StatusBadRequest, "Demande expirée : recommencez.")
		return
	}
	if c.code == "" && !byPasskey(r) {
		jsonError(w, http.StatusForbidden, "Session fermée : reconnectez-vous.")
		return
	}
	rp, blob, credID, err := s.verifyAttestation(r, c, in.Credential)
	if err != nil {
		var rpe rpError
		if errors.As(err, &rpe) {
			s.ceremonyFail(w, err)
			return
		}
		slog.Warn("enregistrement de passkey refusé", "depuis", s.clientIP(r), "erreur", err)
		jsonError(w, http.StatusBadRequest, "L'enregistrement de la passkey a échoué.")
		return
	}
	p, err := s.Store.AddPasskey(r.Context(), store.Passkey{
		CredID: credID, Name: cleanName(in.Name), RPID: rp.ID, Credential: blob,
	}, c.code)
	switch {
	case errors.Is(err, store.ErrBadPasskeyCode):
		s.failed(r, viaCode)
		jsonError(w, http.StatusForbidden, s.Place.Say(msgBadCode))
		return
	case errors.Is(err, store.ErrTooManyPasskeys), errors.Is(err, store.ErrPasskeyExists):
		jsonError(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		s.ceremonyFail(w, err)
		return
	}
	s.enrolled(r, p, c.code != "")
	if !byPasskey(r) {
		if err := s.startSession(w, r, store.SessionPasskey, &p); err != nil {
			s.ceremonyFail(w, err)
			return
		}
		// La session vient d'être ouverte avec elle : c'est sa dernière connexion.
		if err := s.Store.TouchPasskey(r.Context(), p.ID, blob); err != nil {
			slog.Warn("passkey : dernière connexion non notée", "erreur", err)
		}
	}
	replyJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// enrolled note une passkey qui vient d'être enregistrée, au journal et dans les journaux.
func (s *Server) enrolled(r *http.Request, p store.Passkey, withCode bool) {
	s.forgetPasskeys()
	slog.Info("passkey enregistrée", "id", p.ID, "nom", p.Name, "domaine", p.RPID, "lecture", p.Reader(), "depuis", s.clientIP(r))
	via := viaPasskey
	if withCode {
		via = viaCode
	}
	s.logAccess(r, store.AccessEvent{Kind: store.AccessPasskeyAdded, Method: via, Who: p.Name, Role: p.Role})
}

// loginOptions commence une connexion par passkey.
func (s *Server) loginOptions(w http.ResponseWriter, r *http.Request) {
	if s.tooMany(w, r) {
		return
	}
	wa, rp, keys, user, err := s.webauthnFor(r)
	if err != nil {
		s.ceremonyFail(w, err)
		return
	}
	if len(keys) == 0 {
		jsonError(w, http.StatusConflict, s.Place.Say("Aucune passkey n'est enregistrée pour "+rp.ID+". Enregistrez-en une avec un code émis sur le serveur : sudo argonis passkey add"))
		return
	}
	assertion, session, err := wa.BeginLogin(user)
	if err != nil {
		s.ceremonyFail(w, err)
		return
	}
	id, err := s.auth.put(ceremony{kind: kindLogin, from: limitKey(s.clientIP(r)), rpID: rp.ID, session: *session})
	if err != nil {
		s.ceremonyFail(w, err)
		return
	}
	replyJSON(w, http.StatusOK, map[string]any{"id": id, "publicKey": assertion.Response})
}

// verifyAssertion vérifie la signature d'une connexion et retrouve la passkey utilisée.
func (s *Server) verifyAssertion(r *http.Request, c ceremony, raw json.RawMessage) (*webauthn.Credential, *store.Passkey, error) {
	wa, rp, keys, user, err := s.webauthnFor(r)
	if err != nil {
		return nil, nil, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil {
		return nil, nil, err
	}
	if rp.ID != c.rpID {
		return nil, nil, errors.New("domaine différent de celui de la demande")
	}
	cred, err := wa.ValidateLogin(user, c.session, parsed)
	if err != nil {
		return nil, nil, err
	}
	id := base64.RawURLEncoding.EncodeToString(cred.ID)
	for i := range keys {
		if keys[i].CredID == id {
			return cred, &keys[i], nil
		}
	}
	return nil, nil, errors.New("passkey inconnue")
}

// loginVerify termine la connexion : signature vérifiée, session ouverte.
func (s *Server) loginVerify(w http.ResponseWriter, r *http.Request) {
	if s.tooMany(w, r) {
		return
	}
	var in struct {
		ID         string          `json:"id"`
		Credential json.RawMessage `json:"credential"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	c, ok := s.auth.take(in.ID, kindLogin)
	if !ok {
		jsonError(w, http.StatusBadRequest, "Demande expirée : recommencez.")
		return
	}
	cred, key, err := s.verifyAssertion(r, c, in.Credential)
	var rpe rpError
	switch {
	case errors.As(err, &rpe):
		s.ceremonyFail(w, err)
		return
	case err != nil:
		s.failed(r, viaPasskey)
		slog.Warn("connexion par passkey refusée", "depuis", s.clientIP(r), "erreur", err)
		jsonError(w, http.StatusUnauthorized, "Connexion refusée.")
		return
	}
	if cred.Authenticator.CloneWarning {
		slog.Warn("passkey : compteur de signatures en recul, la clé a peut-être été copiée", "id", key.ID, "nom", key.Name)
	}
	blob, _ := json.Marshal(cred)
	if err := s.Store.TouchPasskey(r.Context(), key.ID, blob); err != nil {
		slog.Warn("passkey : dernière connexion non notée", "erreur", err)
	}
	if err := s.startSession(w, r, store.SessionPasskey, key); err != nil {
		s.ceremonyFail(w, err)
		return
	}
	replyJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---- Page de connexion et liste des passkeys ----

type loginData struct {
	Tab      string
	Version  string
	HasKeys  bool   // une passkey vaut pour l'adresse de cette page
	AnyKeys  bool   // une passkey existe, pour cette adresse ou une autre
	Password bool   // la connexion par mot de passe est permise
	Domain   string // domaine des passkeys
	Problem  string // adresse inutilisable pour les passkeys
	Exposure exposure
	Next     string // où revenir après la connexion (chemin local)
	NextQ    string // le même, pour une adresse (« ?suite=… » ou vide)
	Refused  string // le mot de passe est refusé à cause d'une passkey de ce domaine
	Effect   string // ce que change l'enregistrement d'une passkey ici, en une phrase
	Broken   string // l'état des passkeys n'a pas pu être lu en entier : la cause et la réparation
	Rescue   bool   // le mot de passe n'est accepté qu'en secours (ARGONIS_PASSWORD_FALLBACK)
}

const pageLogin = "connexion"

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	next := localPath(r.URL.Query().Get(paramNext))
	if sessionFrom(r.Context()) != nil {
		http.Redirect(w, r, next, http.StatusSeeOther) //nolint:gosec // G710 : chemin local vérifié par localPath
		return
	}
	d := loginData{Tab: pageLogin, Version: s.Version, Password: s.passwordAllowed(r.Context()), AnyKeys: s.hasPasskeys(r.Context()), Next: next}
	if next != "/" {
		d.NextQ = "?" + paramNext + "=" + url.QueryEscape(next)
	}
	ks := s.keyState(r.Context())
	d.Broken, d.Rescue = ks.broken, s.PasswordFallback && ks.cut && ks.broken == ""
	status := http.StatusOK
	_, rp, keys, _, err := s.webauthnFor(r)
	var rpe rpError
	switch {
	case errors.As(err, &rpe):
		d.Problem = rpe.msg
	case err != nil:
		// Jamais un 500 muet : le propriétaire doit savoir pourquoi il ne peut pas entrer.
		slog.Error("page de connexion", "erreur", err)
		d.Problem, status = cmp.Or(ks.broken, brokenKeys), http.StatusServiceUnavailable
	}
	if d.Problem == d.Broken {
		d.Broken = "" // déjà dit
	}
	if ks.broken == brokenKeys {
		status = http.StatusServiceUnavailable // la base répond mal : à réessayer
	}
	d.Domain, d.HasKeys = rp.ID, len(keys) > 0
	d.Refused, d.Effect = s.passwordRefused(r.Context()), s.enrollEffect(r.Context(), rp.ID)
	d.Exposure = s.exposureOf(r)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	d.Problem, d.Broken = s.Place.Say(d.Problem), s.Place.Say(d.Broken)
	s.render(w, pageLogin, "layout", d)
}

// passkeysData : la liste des passkeys, dans les réglages.
type passkeysData struct {
	Passkeys []store.Passkey
	Current  string // la passkey de cette session
	ByKey    bool   // session ouverte par passkey : ajout sans code, révocation permise
	Session  bool   // une session est ouverte (bouton de déconnexion)
	Password bool   // un mot de passe est défini
	Fallback bool   // et il reste accepté malgré les passkeys
	Domain   string
	Problem  string
	Error    string
	Now      time.Time
	Refused  string // le mot de passe est refusé à cause d'une passkey de ce domaine
	Effect   string // ce que change l'ajout d'une passkey ici, en une phrase

	Sessions  []store.WebSessionInfo // sessions ouvertes
	SessionID string                 // celle de cette requête ("" : HTTP Basic, sans session)
	Others    int                    // sessions autres que celle-ci
	Locked    bool                   // sans passkey ni mot de passe, le dashboard est fermé
	Exposure  exposure               // la page est-elle servie en clair, et comment l'éviter
	// ClearAccepted : un administrateur a accepté le dashboard en clair (l'aperçu ne le dit
	// plus) ; zéro sinon.
	ClearAccepted time.Time

	Access      []store.AccessEvent // journal des accès, le plus récent d'abord
	NoAlerts    bool                // aucune destination d'alerte : les alertes d'accès ne partent pas
	Invite      string              // code d'invitation en lecture seule qui vient d'être créé
	InviteUntil string              // son heure d'expiration
	InviteURL   string              // page de connexion à donner au collègue
	// InviteFolder : le dossier auquel l'invitation limite le lecteur ("" : tout le parc).
	InviteFolder string
	Folders      []store.Folder // les dossiers à proposer pour une invitation limitée
	InviteLocal  bool           // passkeys pour localhost : le collègue passera par un tunnel SSH
}

// PasswordState dit en quelques mots ce que vaut le mot de passe, pour la page Accès.
func (d passkeysData) PasswordState() string {
	switch {
	case !d.Password:
		return "aucun"
	case d.Refused != "":
		return "refusé (passkey pour " + d.Refused + ")"
	case d.Fallback:
		return "accepté (secours ARGONIS_PASSWORD_FALLBACK)"
	}
	return "accepté jusqu'à une passkey pour l'adresse du dashboard"
}

func (s *Server) passkeysData(r *http.Request) (passkeysData, error) {
	d := passkeysData{ByKey: byPasskey(r), Password: s.Password != "", Fallback: s.PasswordFallback, Now: time.Now(), Locked: s.Locked}
	if ws := sessionFrom(r.Context()); ws != nil {
		d.Session, d.Current, d.SessionID = true, ws.PasskeyID, ws.ID
	}
	var err error
	if d.Passkeys, err = s.Store.Passkeys(r.Context()); err != nil {
		return d, err
	}
	if d.Sessions, err = s.Store.WebSessions(r.Context()); err != nil {
		return d, err
	}
	if d.Access, err = s.Store.AccessLog(r.Context(), 10); err != nil {
		return d, err
	}
	d.NoAlerts = !s.hasAlertHooks(r.Context())
	for _, x := range d.Sessions {
		if x.ID != d.SessionID {
			d.Others++
		}
	}
	rp, err := s.relyingPartyOf(r)
	var rpe rpError
	if errors.As(err, &rpe) {
		d.Problem = rpe.msg
	}
	d.Domain = rp.ID
	if d.ByKey {
		if d.Folders, err = s.Store.Folders(r.Context(), store.ScopeOf(r.Context())); err != nil {
			return d, err
		}
	}
	d.Refused, d.Effect = s.passwordRefused(r.Context()), s.enrollEffect(r.Context(), rp.ID)
	d.Exposure = s.exposureOf(r)
	d.ClearAccepted = s.clearAccepted(r)
	return d, nil
}

// enrollEffect dit, avant l'enregistrement, ce que change une passkey pour le domaine rpID :
// seule une passkey du domaine déclaré du dashboard coupe le mot de passe.
func (s *Server) enrollEffect(ctx context.Context, rpID string) string {
	k := s.keyState(ctx)
	switch {
	case rpID == "":
		return ""
	case s.Password == "":
		if !k.any {
			return "À partir de maintenant, le dashboard demandera une passkey."
		}
		return ""
	case k.cut:
		return "" // déjà refusé
	case rpID == k.dash && rpID != hostLocal:
		if s.PasswordFallback {
			return "Le mot de passe restera accepté, en secours (ARGONIS_PASSWORD_FALLBACK)."
		}
		return "À partir de maintenant, le mot de passe sera refusé, à toutes les adresses du dashboard."
	case k.dash == "" || k.dash == hostLocal:
		return "Le mot de passe restera accepté : seule une passkey pour l'adresse déclarée du dashboard (réglage « Adresse du dashboard ») le coupera."
	}
	return "Le mot de passe restera accepté : seule une passkey pour " + k.dash + " le coupera."
}

func (s *Server) passkeysFragment(w http.ResponseWriter, r *http.Request) {
	d, err := s.passkeysData(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, "partials", "passkeys", d)
}

// revokePasskey révoque une passkey et ferme ses sessions. Réservé aux sessions ouvertes par
// passkey : un mot de passe de secours ne doit pas pouvoir retirer les passkeys.
func (s *Server) revokePasskey(w http.ResponseWriter, r *http.Request) {
	d, err := s.passkeysData(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !d.ByKey {
		s.passkeysError(w, r, "Révoquer une passkey demande une session ouverte par passkey (ou, sur le serveur : sudo argonis passkey revoke <id>).")
		return
	}
	id := r.PathValue("id")
	switch err := s.Store.DeletePasskey(r.Context(), id); {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		s.fail(w, err)
		return
	default:
		slog.Info("passkey révoquée", "id", id, "depuis", s.clientIP(r))
		e := store.AccessEvent{Kind: store.AccessPasskeyRevoke, Method: viaPasskey, Who: id}
		for _, p := range d.Passkeys {
			if p.ID == id {
				e.Who, e.Role = p.Name, p.Role
			}
		}
		s.logAccess(r, e)
	}
	s.forgetPasskeys()
	if id == d.Current { // sa propre clé : la session vient d'être fermée
		clearSession(w)
		w.Header().Set("HX-Redirect", pathLogin)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.passkeysFragment(w, r)
}

// closeSession ferme une session de la liste. Fermer la sienne, c'est se déconnecter ;
// fermer celle d'un autre demande une session ouverte par passkey, comme révoquer une passkey.
func (s *Server) closeSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ws := sessionFrom(r.Context())
	if ws != nil && id == ws.ID {
		s.logout(w, r)
		return
	}
	if !byPasskey(r) {
		s.passkeysError(w, r, "Fermer la session d'un autre appareil demande une session ouverte par passkey (ou, sur le serveur : sudo argonis passkey sessions --close <id>).")
		return
	}
	switch err := s.Store.CloseWebSession(r.Context(), id); {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		s.fail(w, err)
		return
	default:
		slog.Info("session du dashboard fermée", "session", id, "depuis", s.clientIP(r))
	}
	s.passkeysFragment(w, r)
}

// closeOtherSessions ferme toutes les sessions sauf celle-ci (passkey perdue ou volée).
func (s *Server) closeOtherSessions(w http.ResponseWriter, r *http.Request) {
	if !byPasskey(r) {
		s.passkeysError(w, r, "Fermer les autres sessions demande une session ouverte par passkey (ou, sur le serveur : sudo argonis passkey sessions --close-all).")
		return
	}
	n, err := s.Store.CloseOtherWebSessions(r.Context(), sessionFrom(r.Context()).ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	slog.Info("autres sessions du dashboard fermées", "nombre", n, "depuis", s.clientIP(r))
	s.passkeysFragment(w, r)
}

// passkeysError réaffiche la page Accès avec un message.
func (s *Server) passkeysError(w http.ResponseWriter, r *http.Request, msg string) {
	d, err := s.passkeysData(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	d.Error = s.Place.Say(msg)
	s.render(w, "partials", "passkeys", d)
}
