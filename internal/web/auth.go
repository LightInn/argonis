package web

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/LightInn/argonis/internal/netlimit"
	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
)

// Connexion au dashboard. Une session (ouverte par passkey ou par mot de passe) suffit
// toujours ; sans session :
//
//   - un mot de passe est défini : HTTP Basic, comme avant les passkeys, jusqu'à ce qu'une
//     passkey existe pour le domaine déclaré du dashboard (passwordCut ; PasswordFallback
//     le garde en secours). Une passkey « localhost » (tunnel SSH) ne le coupe jamais : le
//     propriétaire ne pourrait plus entrer par son adresse habituelle ;
//   - sinon, une passkey existe : il faut une session ;
//   - ni l'un ni l'autre : accès libre sur une écoute locale, dashboard verrouillé sinon
//     (seule la page de connexion répond, pour enregistrer la première passkey).
//
// Enregistrer une passkey demande une session ouverte par passkey, ou un code à usage unique
// émis sur le serveur (argonis passkey add).

// sessionCookie : le cookie de session, HttpOnly, Secure et SameSite=Lax. Lax et non Strict :
// un lien d'alerte (Slack, Discord, e-mail) est une navigation venue d'un autre site, qui doit
// ouvrir la faille sans redemander la passkey. Les envois (POST) restent gardés par sameSite.
const sessionCookie = "argonis_session"

// Adresses de la connexion.
const (
	pathLogin = "/connexion"
	pathBasic = "/connexion/mot-de-passe"
)

// Limite des tentatives : au-delà de maxFails échecs en failWindow, l'adresse attend la fin
// de la fenêtre.
const (
	maxFails   = 10
	failWindow = 5 * time.Minute
)

// authState : ce que la connexion garde en mémoire (cérémonies en cours, échecs récents).
type authState struct {
	mu         sync.Mutex
	keysAt     time.Time
	keys       keyState
	ceremonies map[string]ceremony
	fails      map[string]*failCount
	swept      time.Time            // dernière purge de fails
	basic      map[string]time.Time // dernière connexion HTTP Basic notée, par adresse
	failLog    failLog              // débit des échecs écrits au journal (accesslog.go)
}

// maxTracked : adresses suivies une à une pour les échecs ; au-delà, les nouvelles partagent
// le compteur de leur réseau (overflowKey).
const maxTracked = 4096

// overflowKey : le compteur partagé d'une adresse en trop, par /24 en IPv4 et /48 en IPv6.
// Un compteur unique laisserait un seul /48 (gratuit chez les fournisseurs de tunnels)
// bloquer toute adresse nouvelle, le propriétaire compris.
func overflowKey(ip string) string {
	p := net.ParseIP(ip)
	switch {
	case p == nil:
		return "*"
	case p.To4() != nil:
		return "*" + p.Mask(net.CIDRMask(24, 32)).String() + "/24"
	}
	return "*" + p.Mask(net.CIDRMask(48, 128)).String() + "/48"
}

type failCount struct {
	n     int
	until time.Time
}

type ctxKey struct{}

// basicKey marque une requête entrée par le mot de passe en HTTP Basic (sans session) : elle a
// une identité, que le journal des gestes qui agissent doit pouvoir dire.
type basicKey struct{}

// byBasic : la requête est entrée par le mot de passe en HTTP Basic.
func byBasic(r *http.Request) bool {
	ok, _ := r.Context().Value(basicKey{}).(bool)
	return ok
}

// sessionFrom renvoie la session de la requête (nil : aucune).
func sessionFrom(ctx context.Context) *store.WebSession {
	ws, _ := ctx.Value(ctxKey{}).(*store.WebSession)
	return ws
}

// actorOf : le contexte de la requête, avec qui décide (passkey, mot de passe, accès local),
// pour l'auteur gardé avec une décision.
func actorOf(ctx context.Context) context.Context {
	ws := sessionFrom(ctx)
	switch {
	case ws != nil && ws.Method == store.SessionPasskey:
		return store.WithActor(ctx, store.ActorPasskey, ws.PasskeyID)
	case ws != nil, ctx.Value(basicKey{}) != nil:
		return store.WithActor(ctx, store.ActorPassword, "")
	}
	return store.WithActor(ctx, store.ActorLocal, "")
}

// byPasskey dit si la requête vient d'une session ouverte par passkey d'administration (une
// passkey de lecture ne donne aucun de ses droits).
func byPasskey(r *http.Request) bool {
	ws := sessionFrom(r.Context())
	return ws != nil && ws.Method == store.SessionPasskey && ws.Role != store.RoleReader
}

// clientIP : l'adresse du client. Derrière un proxy inverse de la même machine, c'est la
// dernière adresse de X-Forwarded-For, celle que le proxy a ajoutée lui-même.
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if !netlimit.Trusted(host, s.TrustedProxies) {
		return host
	}
	// Derrière un ou plusieurs proxys de confiance : le client est la dernière adresse de
	// X-Forwarded-For qui n'est pas elle-même un proxy de confiance (les précédentes viennent
	// du client, qui les écrit à sa guise).
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		hop := strings.TrimSpace(hops[i])
		if net.ParseIP(hop) == nil {
			break
		}
		host = hop
		if !netlimit.Trusted(hop, s.TrustedProxies) {
			break
		}
	}
	return host
}

// limitKey : la clé d'une adresse pour la limite des tentatives (IPv6 : son /64).
func limitKey(ip string) string { return netlimit.Key(ip) }

// blocked renvoie le temps d'attente imposé à une adresse (0 : aucune).
func (a *authState) blocked(ip string) time.Duration {
	key := limitKey(ip)
	a.mu.Lock()
	defer a.mu.Unlock()
	f := a.fails[key]
	if f == nil && len(a.fails) >= maxTracked {
		key = overflowKey(ip)
		f = a.fails[key]
	}
	if f == nil {
		return 0
	}
	left := time.Until(f.until)
	if left <= 0 {
		delete(a.fails, key)
		return 0
	}
	if f.n < maxFails {
		return 0
	}
	return left
}

// fail compte une tentative ratée.
func (a *authState) fail(addr string) {
	ip := limitKey(addr)
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	if a.fails == nil {
		a.fails = map[string]*failCount{}
	}
	// Un balayage d'adresses (un /48 IPv6 contient 65 536 /64) ne fait pas grossir la table
	// sans fin : purge au plus toutes les 30 s, puis les adresses en trop partagent le compteur
	// de leur réseau.
	if len(a.fails) >= maxTracked && now.Sub(a.swept) > 30*time.Second {
		a.swept = now
		for k, f := range a.fails {
			if now.After(f.until) {
				delete(a.fails, k)
			}
		}
	}
	if _, known := a.fails[ip]; !known && len(a.fails) >= maxTracked {
		ip = overflowKey(addr)
	}
	f := a.fails[ip]
	if f == nil || now.After(f.until) {
		f = &failCount{until: now.Add(failWindow)}
		a.fails[ip] = f
	}
	f.n++
}

// tooMany répond 429 si l'adresse a épuisé ses tentatives.
func (s *Server) tooMany(w http.ResponseWriter, r *http.Request) bool {
	wait := s.auth.blocked(s.clientIP(r))
	if wait <= 0 {
		return false
	}
	w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
	jsonError(w, http.StatusTooManyRequests, fmt.Sprintf("Trop de tentatives. Réessayez dans %s.", dur(wait)))
	return true
}

// hostLocal : le domaine des passkeys d'un dashboard ouvert par un tunnel SSH.
const hostLocal = "localhost"

// keyState : ce que permettent les passkeys enregistrées.
type keyState struct {
	any   bool            // au moins une passkey d'administration
	rpIDs map[string]bool // domaines qui ont une passkey, de lecture comprise (écran de connexion)
	dash  string          // domaine déclaré du dashboard ("" : aucun)
	cut   bool            // une passkey d'administration existe pour dash (hors localhost) : le mot de passe est coupé
	// broken : pourquoi l'état n'a pas pu être lu en entier, quand cela ferme le mot de passe
	// ("" : rien d'anormal). La page de connexion le dit, avec la réparation.
	broken string
}

// Causes d'un état des passkeys illisible, dites sur la page de connexion.
const (
	brokenKeys     = "Les passkeys enregistrées n'ont pas pu être lues : seule une session déjà ouverte passe. Réessayez dans un instant ; si cela dure, voyez journalctl -u argonis-web sur le serveur."
	brokenRead     = "Les réglages n'ont pas pu être lus : sans l'adresse du dashboard, le mot de passe est refusé tant que des passkeys existent. Réessayez dans un instant ; si cela dure, voyez journalctl -u argonis-web sur le serveur."
	brokenSettings = "Les réglages enregistrés sont illisibles (meta.settings) : sans l'adresse du dashboard, le mot de passe est refusé tant que des passkeys existent. Sur le serveur : sudo argonis settings repair (le contenu illisible est mis de côté dans un fichier), puis rechargez cette page."
)

// errSettingsUnreadable : meta.settings n'est pas du JSON.
var errSettingsUnreadable = errors.New("réglages enregistrés illisibles (meta.settings)")

// usableAt dit si une passkey vaut pour l'adresse de la requête (choix de l'écran seulement :
// l'en-tête Host vient du client, il ne décide jamais de ce qui est accepté).
func (k keyState) usableAt(r *http.Request) bool {
	host := hostOnly(r.Host)
	if host == hostLocal {
		return k.rpIDs[host]
	}
	return k.dash != "" && (host == k.dash || strings.HasSuffix(host, "."+k.dash)) && k.rpIDs[k.dash]
}

// keyState lit l'état des passkeys. Gardé quelques secondes : la question est posée à chaque
// requête sans session, et une révocation en ligne de commande vient d'un autre processus.
func (s *Server) keyState(ctx context.Context) keyState {
	s.auth.mu.Lock()
	defer s.auth.mu.Unlock()
	if time.Since(s.auth.keysAt) < 3*time.Second {
		return s.auth.keys
	}
	keys, err := s.Store.Passkeys(ctx)
	if err != nil {
		slog.Error("lecture des passkeys", "erreur", err)
		return keyState{any: true, cut: true, broken: brokenKeys} // dans le doute, exiger une passkey
	}
	// Une passkey de lecture ne décide de rien : inviter un collègue ne coupe pas le mot de
	// passe du propriétaire et ne ferme pas l'accès local.
	k := keyState{rpIDs: map[string]bool{}}
	admin := map[string]bool{}
	for _, p := range keys {
		k.rpIDs[p.RPID] = true
		if !p.Reader() {
			k.any, admin[p.RPID] = true, true
		}
	}
	dash, err := s.dashboardHost(ctx)
	switch {
	case err != nil && !k.any:
		// Aucune passkey d'administration : il n'y a rien à protéger en fermant, et fermer enfermerait dehors le
		// propriétaire. Sans domaine lu, rien ne coupe le mot de passe.
		slog.Error("lecture de l'adresse du dashboard (sans passkey, le mot de passe reste accepté)", "erreur", err)
		return k
	case err != nil:
		// Des passkeys existent : sans domaine sûr, l'une d'elles coupe peut-être le mot de passe.
		slog.Error("lecture de l'adresse du dashboard (mot de passe refusé)", "erreur", err)
		k.cut, k.broken = true, brokenRead
		if errors.Is(err, errSettingsUnreadable) {
			k.broken = brokenSettings
		}
		return k
	}
	k.dash = dash
	k.cut = k.dash != "" && k.dash != hostLocal && admin[k.dash]
	s.auth.keysAt, s.auth.keys = time.Now(), k
	return k
}

// hasPasskeys dit si une passkey d'administration existe, pour un domaine ou un autre.
func (s *Server) hasPasskeys(ctx context.Context) bool { return s.keyState(ctx).any }

func (s *Server) forgetPasskeys() {
	s.auth.mu.Lock()
	s.auth.keysAt = time.Time{}
	s.auth.mu.Unlock()
}

// passwordAllowed : le mot de passe ouvre le dashboard tant qu'aucune passkey n'existe pour le
// domaine déclaré du dashboard, puis seulement si ARGONIS_PASSWORD_FALLBACK l'autorise.
func (s *Server) passwordAllowed(ctx context.Context) bool {
	return s.Password != "" && (s.PasswordFallback || !s.keyState(ctx).cut)
}

// passwordRefused renvoie le domaine dont la passkey coupe le mot de passe ("" : il n'est pas
// refusé, ou il n'y en a pas).
func (s *Server) passwordRefused(ctx context.Context) string {
	if s.Password == "" || s.passwordAllowed(ctx) {
		return ""
	}
	return s.keyState(ctx).dash
}

// passwordOK vérifie l'en-tête HTTP Basic. tried est vrai quand un mot de passe a été présenté.
func (s *Server) passwordOK(r *http.Request) (ok, tried bool) {
	_, pass, has := r.BasicAuth()
	if !has {
		return false, false
	}
	return subtle.ConstantTimeCompare([]byte(pass), []byte(s.Password)) == 1, true
}

// publicPath : ce qui répond sans session. Les adresses de connexion et d'enregistrement
// vérifient elles-mêmes ce qu'elles autorisent.
func publicPath(p string) bool {
	return p == pathHealthz || p == "/favicon.ico" || strings.HasPrefix(p, "/static/") ||
		p == pathLogin || strings.HasPrefix(p, pathLogin+"/") || p == "/passkeys/options" || p == "/passkeys/verifier"
}

// sameSite refuse les requêtes qui modifient quelque chose sans venir du dashboard lui-même.
// L'en-tête HX-Request ne peut pas être posé par un autre site sans accord CORS, que le
// serveur ne donne jamais ; Sec-Fetch-Site, quand le navigateur l'envoie, le confirme. Avec
// un cookie SameSite=Strict, c'est une garde en plus : le cookie ne part déjà pas d'un autre site.
func sameSite(r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	if r.Header.Get("HX-Request") != "true" {
		return false
	}
	site := r.Header.Get("Sec-Fetch-Site")
	return site == "" || site == "same-origin" || site == "none"
}

// authenticate laisse passer la requête, ou répond lui-même (401, 429 ou renvoi vers la
// page de connexion) et renvoie nil.
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) *http.Request {
	ws, ok, err := s.cookieSession(r)
	switch {
	case err != nil:
		s.fail(w, err)
		return nil
	case ok:
		return r.WithContext(context.WithValue(r.Context(), ctxKey{}, &ws))
	}
	public := publicPath(r.URL.Path)
	keys := s.keyState(r.Context())
	if s.passwordAllowed(r.Context()) && r.URL.Path != pathBasic {
		switch s.basicAuth(w, r) {
		case authOK:
			return r.WithContext(context.WithValue(r.Context(), basicKey{}, true))
		case authDone:
			return nil
		}
		// Sans passkey utilisable à cette adresse, le navigateur demande le mot de passe,
		// comme avant les passkeys ; sinon, la page de connexion propose les deux.
		if !public && !keys.usableAt(r) {
			w.Header().Set("WWW-Authenticate", `Basic realm="Argonis", charset="UTF-8"`)
			http.Error(w, "authentification requise", http.StatusUnauthorized)
			return nil
		}
	}
	if public || (!keys.any && s.Password == "" && !s.Locked && !proxied(r)) {
		return r
	}
	toLogin(w, r)
	return nil
}

// proxied : la requête a traversé un proxy inverse. Sans verrou (Locked), le dashboard n'écoute
// qu'en boucle locale et laisse entrer sans connexion qui est sur la machine (tunnel SSH,
// navigateur local) ; un proxy inverse s'y connecte aussi, mais pour le compte d'un visiteur
// quelconque. Il s'annonce par ses en-têtes : Caddy et Traefik ajoutent X-Forwarded-For, nginx
// avec proxy_set_header.
func proxied(r *http.Request) bool {
	for _, h := range []string{"X-Forwarded-For", "Forwarded", "X-Real-Ip", "X-Forwarded-Host", "X-Forwarded-Proto"} {
		if r.Header.Get(h) != "" {
			return true
		}
	}
	return false
}

// toLogin renvoie une page demandée par le navigateur vers la connexion, qui y ramènera ;
// un fragment htmx ou un appel de script reçoit 401, et htmx suit HX-Redirect vers la
// connexion, qui ramènera à la page affichée.
func toLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.Header.Get("HX-Request") != "true" && strings.Contains(r.Header.Get("Accept"), "text/html") {
		http.Redirect(w, r, loginURL(r.URL.RequestURI()), http.StatusSeeOther) //nolint:gosec // G710 : chemin local vérifié par localPath
		return
	}
	back := ""
	if u, err := url.Parse(r.Header.Get("HX-Current-URL")); err == nil && hostOnly(u.Host) == hostOnly(r.Host) {
		back = u.RequestURI()
	}
	w.Header().Set("HX-Redirect", loginURL(back))
	http.Error(w, "connexion requise", http.StatusUnauthorized)
}

// paramNext : le paramètre de la page de connexion qui dit où revenir.
const paramNext = "suite"

// loginURL : la page de connexion, avec la page où revenir quand il y en a une.
func loginURL(next string) string {
	if next = localPath(next); next == "/" {
		return pathLogin
	}
	return pathLogin + "?" + paramNext + "=" + url.QueryEscape(next)
}

// localPath garde une adresse de retour si c'est un chemin de ce dashboard, « / » sinon : elle
// commence par « / » mais pas par « // » ni « /\ » (que les navigateurs lisent comme une
// autre machine), sans caractère de contrôle, et ne ramène pas à la connexion.
func localPath(p string) string {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") || len(p) > 2048 {
		return "/"
	}
	for _, c := range p {
		if c < 0x20 || c == 0x7f || c == '\\' {
			return "/"
		}
	}
	u, err := url.Parse(p)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Path == pathLogin || strings.HasPrefix(u.Path, pathLogin+"/") {
		return "/"
	}
	return p
}

// cookieSession lit la session du cookie (ok faux : aucune session valable). Une session
// ouverte par mot de passe ne vaut plus quand le mot de passe n'est plus accepté.
func (s *Server) cookieSession(r *http.Request) (store.WebSession, bool, error) {
	token := ""
	if c, err := r.Cookie(sessionCookie); err == nil {
		token = c.Value
	}
	if token == "" {
		return store.WebSession{}, false, nil
	}
	ws, err := s.Store.WebSessionOf(r.Context(), token)
	switch {
	case errors.Is(err, store.ErrBadSession):
		return ws, false, nil
	case err != nil:
		return ws, false, err
	}
	return ws, ws.Method == store.SessionPasskey || s.passwordAllowed(r.Context()), nil
}

// Issues de la vérification HTTP Basic.
const (
	authNone = iota // pas de mot de passe présenté, ou mauvais
	authOK          // mot de passe juste
	authDone        // réponse déjà envoyée (trop de tentatives)
)

// basicAuth vérifie le mot de passe présenté, en comptant les échecs.
func (s *Server) basicAuth(w http.ResponseWriter, r *http.Request) int {
	ok, tried := s.passwordOK(r)
	switch {
	case !tried:
		return authNone
	case s.tooMany(w, r):
		return authDone
	case ok:
		s.basicSeen(r)
		return authOK
	}
	s.failed(r, viaPassword)
	return authNone
}

// startSession ouvre une session et pose son cookie.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, method string, key *store.Passkey) error {
	passkeyID, reader := "", false
	if key != nil {
		passkeyID, reader = key.ID, key.Reader()
	}
	token, exp, err := s.Store.CreateWebSession(r.Context(), method, passkeyID, s.clientIP(r))
	if err != nil {
		return err
	}
	_ = exp // le cookie dure le maximum ; c'est la base qui décide de l'expiration
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: token, Path: "/", MaxAge: int(store.WebSessionMax.Seconds()),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
	mark := markNone
	switch {
	case reader && key.Folder != "":
		mark = markFolder
	case reader:
		mark = markReadOnly
	}
	markReader(w, mark)
	slog.Info("connexion au dashboard", "méthode", method, "lecture", reader, "depuis", s.clientIP(r))
	via := viaPassword
	if key != nil {
		via = viaPasskey
	}
	s.loggedIn(r, via, key)
	return nil
}

func clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	markReader(w, markNone)
}

// logout ferme la session et renvoie vers la page de connexion.
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if err := s.Store.DeleteWebSession(r.Context(), c.Value); err != nil {
			s.fail(w, err)
			return
		}
	}
	clearSession(w)
	w.Header().Set("HX-Redirect", pathLogin)
	w.WriteHeader(http.StatusNoContent)
}

// passwordLogin : connexion de secours par mot de passe (HTTP Basic), qui ouvre une session.
func (s *Server) passwordLogin(w http.ResponseWriter, r *http.Request) {
	if !s.passwordAllowed(r.Context()) {
		http.Error(w, s.Place.Say("connexion par mot de passe désactivée : une passkey existe pour "+s.keyState(r.Context()).dash+
			" (secours sur le serveur : sudo argonis passkey revoke <id>, ou ARGONIS_PASSWORD_FALLBACK=true)"), http.StatusNotFound)
		return
	}
	if s.tooMany(w, r) {
		return
	}
	ok, tried := s.passwordOK(r)
	if !ok {
		if tried {
			s.failed(r, viaPassword)
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="Argonis", charset="UTF-8"`)
		http.Error(w, "authentification requise", http.StatusUnauthorized)
		return
	}
	if err := s.startSession(w, r, store.SessionPassword, nil); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, localPath(r.URL.Query().Get(paramNext)), http.StatusSeeOther) //nolint:gosec // G710 : chemin local vérifié par localPath
}

// relyingParty est le domaine pour lequel les passkeys valent, et l'origine attendue.
type relyingParty struct {
	ID      string
	Origins []string
}

// errNoRP : WebAuthn exige un nom de domaine stable et HTTPS.
type rpError struct{ msg string }

func (e rpError) Error() string { return e.msg }

// hostOnly retire le port d'un en-tête Host.
func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return strings.ToLower(h)
	}
	return strings.ToLower(strings.Trim(hostport, "[]"))
}

// dashboardHost : le domaine déclaré du dashboard (réglage « Adresse du dashboard » ou
// ARGONIS_DASHBOARD_URL), sinon celui d'ARGONIS_PUBLIC_URL. Une erreur de lecture des
// réglages est rendue, jamais remplacée par l'environnement : ce domaine décide si le mot de
// passe est coupé.
func (s *Server) dashboardHost(ctx context.Context) (string, error) {
	// settings.Parse lit un JSON illisible comme des réglages vides : ici, ce serait oublier
	// le domaine et rouvrir le mot de passe.
	if raw, err := s.Store.Meta(ctx, settings.MetaKey); err != nil {
		return "", err
	} else if raw != "" && !json.Valid([]byte(raw)) {
		return "", errSettingsUnreadable
	}
	cur, _, err := settings.Snapshot(ctx, s.Store, s.Fallback)
	if err != nil {
		return "", err
	}
	candidates := []string{s.Fallback.DashboardURL, s.Fallback.PublicURL}
	for _, f := range cur {
		if f.Key == keyDashboardURL && f.Value != "" {
			candidates[0] = f.Value
		}
	}
	for _, c := range candidates {
		if u, err := url.Parse(c); err == nil && u.Hostname() != "" && net.ParseIP(u.Hostname()) == nil {
			return strings.ToLower(u.Hostname()), nil
		}
	}
	return "", nil
}

// relyingPartyOf choisit le domaine des passkeys pour cette requête : « localhost » quand le
// dashboard est ouvert par là (tunnel SSH), sinon le domaine déclaré, que l'adresse demandée
// doit porter. Une passkey ne vaut que pour le domaine où elle a été enregistrée.
func (s *Server) relyingPartyOf(r *http.Request) (relyingParty, error) {
	host := hostOnly(r.Host)
	if host == hostLocal {
		return relyingParty{ID: host, Origins: []string{"http://" + r.Host, "https://" + r.Host}}, nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		// 127.0.0.1 : la même machine, mais une passkey ne vaut pas pour une adresse IP.
		return relyingParty{}, rpError{fmt.Sprintf("Les passkeys ne valent pas pour une adresse IP : ouvrez ce dashboard par %s (même machine ou tunnel SSH).", localURL(r.Host))}
	}
	declared, err := s.dashboardHost(r.Context())
	switch {
	case errors.Is(err, errSettingsUnreadable):
		return relyingParty{}, rpError{brokenSettings}
	case err != nil:
		return relyingParty{}, err
	case declared == hostLocal:
		return relyingParty{}, rpError{fmt.Sprintf("L'adresse déclarée du dashboard est localhost : ses passkeys ne valent que par %s (même machine ou tunnel SSH).", localURL(r.Host))}
	}
	switch {
	case declared == "":
		return relyingParty{}, rpError{"Les passkeys demandent une adresse stable en HTTPS : indiquez celle du dashboard (réglage « Adresse du dashboard », ARGONIS_DASHBOARD_URL ou ARGONIS_PUBLIC_URL), ou ouvrez-le par http://localhost (tunnel SSH)."}
	case host != declared && !strings.HasSuffix(host, "."+declared):
		return relyingParty{}, rpError{fmt.Sprintf("Les passkeys de ce dashboard valent pour %s : ouvrez-le par https://%s (cette page est servie sous %s).", declared, declared, host)}
	}
	return relyingParty{ID: declared, Origins: []string{"https://" + r.Host}}, nil
}

// localURL : l'adresse locale du dashboard, au port de la requête (8484 s'il n'en a pas).
func localURL(host string) string {
	port := "8484"
	if _, p, err := net.SplitHostPort(host); err == nil && p != "" {
		port = p
	}
	return "http://localhost:" + port
}
