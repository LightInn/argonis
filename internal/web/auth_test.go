package web

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"

	"github.com/LightInn/argonis/internal/netlimit"
	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// authenticator est un authentificateur logiciel : une clé ES256, attestation « none ».
type authenticator struct {
	key   *ecdsa.PrivateKey
	id    []byte
	count uint32
}

func newAuthenticator(t *testing.T) *authenticator {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	return &authenticator{key: k, id: id}
}

var b64 = base64.RawURLEncoding

func (a *authenticator) authData(rpID string, attested bool) []byte {
	h := sha256.Sum256([]byte(rpID))
	var b bytes.Buffer
	b.Write(h[:])
	flags := byte(0x01 | 0x04) // présence et vérification de l'utilisateur
	if attested {
		flags |= 0x40
	}
	b.WriteByte(flags)
	a.count++
	_ = binary.Write(&b, binary.BigEndian, a.count)
	if attested {
		b.Write(make([]byte, 16)) // AAGUID nul
		_ = binary.Write(&b, binary.BigEndian, uint16(len(a.id)))
		b.Write(a.id)
		pub, err := a.key.PublicKey.Bytes() // 0x04 | X | Y
		if err != nil {
			panic(err)
		}
		cose, err := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: pub[33:]})
		if err != nil {
			panic(err)
		}
		b.Write(cose)
	}
	return b.Bytes()
}

func clientData(kind, challenge, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}

// create répond à des options d'enregistrement.
func (a *authenticator) create(t *testing.T, opts map[string]any, origin string) map[string]any {
	t.Helper()
	pk := opts["publicKey"].(map[string]any)
	rpID := pk["rp"].(map[string]any)["id"].(string)
	att, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": a.authData(rpID, true)})
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"id": b64.EncodeToString(a.id), "rawId": b64.EncodeToString(a.id), "type": "public-key",
		"clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(clientData("webauthn.create", pk["challenge"].(string), origin)),
			"attestationObject": b64.EncodeToString(att),
		},
	}
}

// get répond à des options de connexion.
func (a *authenticator) get(t *testing.T, opts map[string]any, origin string) map[string]any {
	t.Helper()
	pk := opts["publicKey"].(map[string]any)
	ad := a.authData(pk["rpId"].(string), false)
	cd := clientData("webauthn.get", pk["challenge"].(string), origin)
	h := sha256.Sum256(cd)
	sum := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"id": b64.EncodeToString(a.id), "rawId": b64.EncodeToString(a.id), "type": "public-key",
		"clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON": b64.EncodeToString(cd), "authenticatorData": b64.EncodeToString(ad),
			"signature": b64.EncodeToString(sig), "userHandle": b64.EncodeToString([]byte("argonis")),
		},
	}
}

const testHost = "localhost:8484"

// client garde les cookies de session entre les requêtes, comme un navigateur.
type client struct {
	t       *testing.T
	h       http.Handler
	cookies map[string]*http.Cookie
	ip      string
	host    string // en-tête Host (testHost par défaut)
}

// origin : l'origine du navigateur, en HTTPS hors localhost comme l'exigent les passkeys.
func (c *client) origin() string {
	if hostOnly(c.host) == "localhost" {
		return "http://" + c.host
	}
	return "https://" + c.host
}

func newClient(t *testing.T, h http.Handler) *client {
	t.Helper()
	return &client{t: t, h: h, cookies: map[string]*http.Cookie{}, ip: "192.0.2.10", host: testHost}
}

func (c *client) do(method, path string, body any, hdr map[string]string) *httptest.ResponseRecorder {
	c.t.Helper()
	var r io.Reader = http.NoBody
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req := httptest.NewRequestWithContext(c.t.Context(), method, "http://"+c.host+path, r)
	req.RemoteAddr = c.ip + ":5555"
	if method == http.MethodPost {
		req.Header.Set("HX-Request", "true")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	for _, ck := range c.cookies {
		req.AddCookie(ck)
	}
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	for _, ck := range rec.Result().Cookies() {
		if ck.MaxAge < 0 {
			delete(c.cookies, ck.Name)
		} else {
			c.cookies[ck.Name] = ck
		}
	}
	return rec
}

func (c *client) json(method, path string, body any) (int, map[string]any) {
	c.t.Helper()
	rec := c.do(method, path, body, nil)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// page demande une page comme un navigateur.
func (c *client) page(path string) *httptest.ResponseRecorder {
	return c.do(http.MethodGet, path, nil, map[string]string{"Accept": "text/html"})
}

// enroll enregistre une passkey (code vide : session déjà ouverte par passkey).
func (c *client) enroll(a *authenticator, code, name string) (int, map[string]any) {
	c.t.Helper()
	code0, opts := c.json(http.MethodPost, "/passkeys/options", map[string]string{"code": code})
	if code0 != http.StatusOK {
		return code0, opts
	}
	return c.json(http.MethodPost, "/passkeys/verifier", map[string]any{"id": opts["id"], "name": name, "credential": a.create(c.t, opts, c.origin())})
}

func (c *client) login(a *authenticator) (int, map[string]any) {
	c.t.Helper()
	code, opts := c.json(http.MethodPost, "/connexion/options", nil)
	if code != http.StatusOK {
		return code, opts
	}
	return c.json(http.MethodPost, "/connexion/verifier", map[string]any{"id": opts["id"], "credential": a.get(c.t, opts, c.origin())})
}

func authServer(t *testing.T, password string, locked bool) (*Server, *store.Store) {
	t.Helper()
	st := storetest.Open(t)
	srv, err := New(st, password, "test")
	if err != nil {
		t.Fatal(err)
	}
	srv.Locked = locked
	return srv, st
}

func TestPasskeyBootstrapNeedsCode(t *testing.T) {
	srv, st := authServer(t, "", true)
	c := newClient(t, srv.Handler())
	a := newAuthenticator(t)

	if rec := c.page("/"); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != pathLogin {
		t.Fatalf("dashboard fermé attendu : %d %s", rec.Code, rec.Header().Get("Location"))
	}
	for _, p := range []string{"/healthz", "/static/passkey.js", pathLogin} {
		if rec := c.page(p); rec.Code != http.StatusOK {
			t.Errorf("%s sans session : %d", p, rec.Code)
		}
	}
	if code, out := c.enroll(a, "", "intrus"); code != http.StatusForbidden {
		t.Fatalf("enregistrement sans code : %d %v", code, out)
	}
	if code, out := c.enroll(a, "ABCD-EFGH-JKMN-PQRS", "intrus"); code != http.StatusForbidden {
		t.Fatalf("enregistrement avec un faux code : %d %v", code, out)
	}
	if has, _ := st.HasPasskeys(t.Context()); has {
		t.Fatal("une passkey a été enregistrée sans code")
	}
	// Une demande valide au départ dont le code a servi entre-temps est refusée à la fin.
	code, _, _ := st.CreatePasskeyCode(t.Context(), time.Minute)
	_, opts := c.json(http.MethodPost, "/passkeys/options", map[string]string{"code": code})
	other := newClient(t, srv.Handler())
	if s, out := other.enroll(newAuthenticator(t), code, "premier"); s != http.StatusOK {
		t.Fatalf("enregistrement avec code : %d %v", s, out)
	}
	if s, out := c.json(http.MethodPost, "/passkeys/verifier", map[string]any{"id": opts["id"], "credential": a.create(t, opts, "http://"+testHost)}); s != http.StatusForbidden {
		t.Fatalf("code consommé deux fois : %d %v", s, out)
	}
}

func TestPasskeyRegisterLoginRevoke(t *testing.T) {
	srv, st := authServer(t, "", true)
	h := srv.Handler()
	ctx := t.Context()
	a := newAuthenticator(t)

	// Enregistrement avec un code : la session s'ouvre.
	c := newClient(t, h)
	code, _, err := st.CreatePasskeyCode(ctx, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if s, out := c.enroll(a, code, "Portable\x00 <test>"); s != http.StatusOK {
		t.Fatalf("enregistrement : %d %v", s, out)
	}
	ck := c.cookies[sessionCookie]
	if ck == nil || !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie de session : %+v", ck)
	}
	if rec := c.page("/"); rec.Code != http.StatusOK {
		t.Fatalf("dashboard après enregistrement : %d", rec.Code)
	}
	keys, _ := st.Passkeys(ctx)
	if len(keys) != 1 || keys[0].Name != "Portable <test>" || keys[0].RPID != "localhost" || keys[0].LastUsed.IsZero() {
		t.Fatalf("passkeys : %+v", keys)
	}
	if rec := c.page("/parametres?tab=acces"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Portable &lt;test&gt;") || !strings.Contains(rec.Body.String(), "cette session") {
		t.Fatalf("liste des passkeys : %d", rec.Code)
	}

	// Une seconde passkey, ajoutée depuis la session, sans code.
	b := newAuthenticator(t)
	if s, out := c.enroll(b, "", "Clé"); s != http.StatusOK {
		t.Fatalf("seconde passkey : %d %v", s, out)
	}

	// Connexion par passkey depuis un autre navigateur.
	d := newClient(t, h)
	d.ip = "192.0.2.20"
	if rec := d.page("/failles"); rec.Code != http.StatusSeeOther {
		t.Fatalf("sans session : %d", rec.Code)
	}
	if s, out := d.login(b); s != http.StatusOK {
		t.Fatalf("connexion : %d %v", s, out)
	}
	if rec := d.page("/failles"); rec.Code != http.StatusOK {
		t.Fatalf("après connexion : %d", rec.Code)
	}
	// Un fragment htmx sans session reçoit 401 et l'ordre de revenir à la connexion.
	e := newClient(t, h)
	if rec := e.do(http.MethodGet, "/status", nil, map[string]string{"HX-Request": "true"}); rec.Code != http.StatusUnauthorized || rec.Header().Get("HX-Redirect") != pathLogin {
		t.Fatalf("fragment sans session : %d %v", rec.Code, rec.Header())
	}

	// Session expirée.
	if err := st.ExpireWebSession(ctx, d.cookies[sessionCookie].Value, time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if rec := d.page("/failles"); rec.Code != http.StatusSeeOther {
		t.Fatalf("session expirée acceptée : %d", rec.Code)
	}

	// Révocation : la passkey b ne connecte plus, et ses sessions sont fermées.
	if s, _ := d.login(b); s != http.StatusOK {
		t.Fatal("reconnexion")
	}
	var bID string
	keys, _ = st.Passkeys(ctx)
	for _, k := range keys {
		if k.Name == "Clé" {
			bID = k.ID
		}
	}
	if rec := c.do(http.MethodPost, "/passkeys/"+bID+"/revoquer", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("révocation : %d %s", rec.Code, rec.Body)
	}
	srv.forgetPasskeys()
	if rec := d.page("/failles"); rec.Code != http.StatusSeeOther {
		t.Fatalf("session d'une passkey révoquée : %d", rec.Code)
	}
	if s, _ := d.login(b); s != http.StatusUnauthorized && s != http.StatusConflict {
		t.Fatalf("connexion avec une passkey révoquée : %d", s)
	}

	// Déconnexion.
	if rec := c.do(http.MethodPost, "/deconnexion", nil, nil); rec.Header().Get("HX-Redirect") != pathLogin {
		t.Fatalf("déconnexion : %d", rec.Code)
	}
	if rec := c.page("/"); rec.Code != http.StatusSeeOther {
		t.Fatalf("après déconnexion : %d", rec.Code)
	}
}

// basicHdr : l'en-tête HTTP Basic d'un navigateur ou d'un script avec le mot de passe.
func basicHdr(pass string) map[string]string {
	return map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("argonis:"+pass)), "Accept": "text/html"}
}

// Aucune passkey : le mot de passe fonctionne comme avant, et la page dit ce que changera la première.
func TestPasswordWithoutPasskey(t *testing.T) {
	srv, _ := authServer(t, "secret", false)
	c := newClient(t, srv.Handler())
	if rec := c.page("/"); rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("sans mot de passe : %d", rec.Code)
	}
	if rec := c.do(http.MethodGet, "/", nil, basicHdr("faux")); rec.Code != http.StatusUnauthorized {
		t.Fatalf("mauvais mot de passe : %d", rec.Code)
	}
	if rec := c.do(http.MethodGet, "/", nil, basicHdr("secret")); rec.Code != http.StatusOK {
		t.Fatalf("mot de passe refusé avant toute passkey : %d", rec.Code)
	}
	if rec := c.do(http.MethodGet, "/healthz", nil, nil); rec.Code != http.StatusOK {
		t.Fatal("/healthz")
	}
	if body := c.page(pathLogin).Body.String(); !strings.Contains(body, "restera accepté") {
		t.Fatal("la page de connexion ne dit pas qu'une passkey localhost garde le mot de passe")
	}
}

// Une passkey localhost (tunnel SSH) seule ne coupe pas le mot de passe : ni sur l'adresse
// habituelle, ni sur le domaine déclaré, ni pour les scripts en HTTP Basic.
func TestLocalhostPasskeyKeepsPassword(t *testing.T) {
	srv, st := authServer(t, "secret", false)
	srv.Fallback.DashboardURL = "https://argonis.exemple.fr"
	h := srv.Handler()
	c := newClient(t, h)
	code, _, _ := st.CreatePasskeyCode(t.Context(), time.Minute)
	if s, out := c.enroll(newAuthenticator(t), code, "tunnel"); s != http.StatusOK {
		t.Fatalf("enregistrement : %d %v", s, out)
	}
	srv.forgetPasskeys()
	for _, host := range []string{"192.0.2.1:8484", "argonis.exemple.fr", testHost} {
		o := newClient(t, h)
		o.host = host
		if rec := o.do(http.MethodGet, "/failles", nil, basicHdr("secret")); rec.Code != http.StatusOK {
			t.Fatalf("%s : mot de passe refusé à cause d'une passkey localhost : %d", host, rec.Code)
		}
	}
	// Sans mot de passe présenté : l'invite HTTP Basic là où aucune passkey ne vaut, la page de
	// connexion (passkey ou mot de passe) sur localhost.
	o := newClient(t, h)
	o.host = "argonis.exemple.fr"
	if rec := o.page("/failles"); rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("adresse habituelle sans mot de passe : %d", rec.Code)
	}
	l := newClient(t, h)
	if rec := l.page("/failles"); rec.Code != http.StatusSeeOther {
		t.Fatalf("localhost sans session : %d", rec.Code)
	}
	if body := l.page(pathLogin).Body.String(); !strings.Contains(body, "connexion par mot de passe") || strings.Contains(body, "Mot de passe refusé") {
		t.Fatal("la page de connexion localhost doit garder la connexion par mot de passe")
	}
}

// Une passkey du domaine déclaré coupe le mot de passe partout, quel que soit l'en-tête Host ;
// la page l'annonce avant, et nomme ensuite les secours. Le repli le garde.
func TestDashboardPasskeyCutsPassword(t *testing.T) {
	srv, st := authServer(t, "secret", false)
	srv.Fallback.DashboardURL = "https://argonis.exemple.fr"
	h := srv.Handler()
	c := newClient(t, h)
	c.host = "argonis.exemple.fr"
	before := c.page(pathLogin).Body.String()
	if !strings.Contains(before, "le mot de passe sera refusé") {
		t.Fatal("la page n'annonce pas que la passkey coupera le mot de passe")
	}
	// Le code tapé peut être une invitation en lecture, qui ne coupe rien : la page le dit.
	if !strings.Contains(before, "Avec un code d'invitation en lecture, rien ne change") {
		t.Error("la page laisse croire qu'une passkey de lecture coupera le mot de passe")
	}
	code, _, _ := st.CreatePasskeyCode(t.Context(), time.Minute)
	if s, out := c.enroll(newAuthenticator(t), code, "portable"); s != http.StatusOK {
		t.Fatalf("enregistrement : %d %v", s, out)
	}
	srv.forgetPasskeys()
	for _, host := range []string{"argonis.exemple.fr", "192.0.2.1:8484", testHost, "autre.exemple.org"} {
		o := newClient(t, h)
		o.host = host
		if rec := o.do(http.MethodGet, "/failles", nil, basicHdr("secret")); rec.Code == http.StatusOK {
			t.Fatalf("%s : mot de passe accepté malgré la passkey du dashboard", host)
		}
		if rec := o.do(http.MethodGet, pathBasic, nil, basicHdr("secret")); rec.Code != http.StatusNotFound {
			t.Fatalf("%s : connexion par mot de passe encore ouverte : %d", host, rec.Code)
		}
	}
	o := newClient(t, h)
	o.host = "argonis.exemple.fr"
	body := o.page(pathLogin).Body.String()
	for _, want := range []string{"Mot de passe refusé", "argonis passkey revoke", "ARGONIS_PASSWORD_FALLBACK=true"} {
		if !strings.Contains(body, want) {
			t.Fatalf("page de connexion sans %q", want)
		}
	}

	// Repli : le mot de passe reste valable en secours, mais ne révoque pas de passkey et
	// n'en ajoute pas sans code.
	srv.PasswordFallback = true
	if rec := o.do(http.MethodGet, "/", nil, basicHdr("secret")); rec.Code != http.StatusOK {
		t.Fatalf("secours par mot de passe refusé : %d", rec.Code)
	}
	if rec := o.do(http.MethodGet, pathBasic, nil, basicHdr("secret")); rec.Code != http.StatusSeeOther || o.cookies[sessionCookie] == nil {
		t.Fatalf("session par mot de passe : %d", rec.Code)
	}
	keys, _ := st.Passkeys(t.Context())
	o.do(http.MethodPost, "/passkeys/"+keys[0].ID+"/revoquer", nil, nil)
	if has, _ := st.HasPasskeys(t.Context()); !has {
		t.Fatal("passkey révoquée par une session de mot de passe")
	}
	if s, _ := o.enroll(newAuthenticator(t), "", "x"); s != http.StatusForbidden {
		t.Fatalf("ajout sans code depuis une session de mot de passe : %d", s)
	}

	// L'adresse du dashboard change : la passkey de l'ancien domaine n'y vaut plus, le mot
	// de passe revient (sans quoi le propriétaire serait enfermé dehors).
	srv.PasswordFallback = false
	srv.Fallback.DashboardURL = "https://nouveau.exemple.fr"
	srv.forgetPasskeys()
	n := newClient(t, h)
	n.host = "nouveau.exemple.fr"
	if rec := n.do(http.MethodGet, "/failles", nil, basicHdr("secret")); rec.Code != http.StatusOK {
		t.Fatalf("nouvelle adresse : %d", rec.Code)
	}
}

func TestLoginRateLimit(t *testing.T) {
	srv, _ := authServer(t, "secret", false)
	c := newClient(t, srv.Handler())
	bad := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("argonis:faux"))}
	for range maxFails {
		if rec := c.do(http.MethodGet, "/", nil, bad); rec.Code != http.StatusUnauthorized {
			t.Fatalf("mauvais mot de passe : %d", rec.Code)
		}
	}
	good := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("argonis:secret"))}
	if rec := c.do(http.MethodGet, "/", nil, good); rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("pas de limite : %d", rec.Code)
	}
	if s, _ := c.json(http.MethodPost, "/passkeys/options", map[string]string{"code": "x"}); s != http.StatusTooManyRequests {
		t.Fatalf("codes non limités : %d", s)
	}
	// Une autre adresse n'est pas touchée.
	d := newClient(t, srv.Handler())
	d.ip = "198.51.100.7"
	if rec := d.do(http.MethodGet, "/", nil, good); rec.Code != http.StatusOK {
		t.Fatalf("autre adresse bloquée : %d", rec.Code)
	}
}

func TestCrossSiteRefused(t *testing.T) {
	srv, _ := authServer(t, "", false)
	c := newClient(t, srv.Handler())
	// Un formulaire d'un autre site ne peut pas poser HX-Request.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+testHost+"/scan", http.NoBody)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST sans HX-Request : %d", rec.Code)
	}
	if rec := c.do(http.MethodPost, "/deconnexion", nil, map[string]string{"Sec-Fetch-Site": "cross-site"}); rec.Code != http.StatusForbidden {
		t.Fatalf("POST d'un autre site : %d", rec.Code)
	}
}

func TestRelyingParty(t *testing.T) {
	srv, _ := authServer(t, "", false)
	req := func(host string) *http.Request {
		return httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+host+"/connexion", http.NoBody)
	}
	if rp, err := srv.relyingPartyOf(req("localhost:8484")); err != nil || rp.ID != "localhost" {
		t.Fatalf("localhost : %+v %v", rp, err)
	}
	if _, err := srv.relyingPartyOf(req("192.0.2.1:8484")); err == nil || !strings.Contains(err.Error(), "ARGONIS_DASHBOARD_URL") {
		t.Fatalf("sans adresse déclarée : %v", err)
	}
	srv.Fallback.DashboardURL = "https://argonis.exemple.fr"
	if rp, err := srv.relyingPartyOf(req("argonis.exemple.fr")); err != nil || rp.ID != "argonis.exemple.fr" || rp.Origins[0] != "https://argonis.exemple.fr" {
		t.Fatalf("domaine déclaré : %+v %v", rp, err)
	}
	if _, err := srv.relyingPartyOf(req("autre.exemple.org")); err == nil {
		t.Fatal("domaine étranger accepté")
	}
	// La page de connexion dit ce qui manque.
	r := req("192.0.2.1:8484")
	srv.Fallback.DashboardURL = ""
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, r)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ARGONIS_DASHBOARD_URL") {
		t.Fatalf("page de connexion sans domaine : %d", rec.Code)
	}
}

func TestLoginReturnsToPage(t *testing.T) {
	srv, st := authServer(t, "secret", false)
	h := srv.Handler()
	code, _, _ := st.CreatePasskeyCode(t.Context(), time.Minute)
	if s, out := newClient(t, h).enroll(newAuthenticator(t), code, "clé"); s != http.StatusOK {
		t.Fatalf("enregistrement : %d %v", s, out)
	}
	srv.forgetPasskeys()

	// Un lien d'alerte ouvert sans session mène à la connexion, qui y ramènera.
	c := newClient(t, h)
	rec := c.page("/vulns/CVE-2026-1111?from=alert")
	want := pathLogin + "?suite=%2Fvulns%2FCVE-2026-1111%3Ffrom%3Dalert"
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
		t.Fatalf("renvoi : %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if body := c.page(want).Body.String(); !strings.Contains(body, `data-next="/vulns/CVE-2026-1111?from=alert"`) {
		t.Fatal("la page de connexion ne garde pas la page demandée")
	}
	// Un fragment htmx : retour à la page affichée.
	rec = c.do(http.MethodGet, "/status", nil, map[string]string{"HX-Request": "true", "HX-Current-URL": "http://" + testHost + "/failles?kev=1"})
	if got := rec.Header().Get("HX-Redirect"); got != pathLogin+"?suite=%2Ffailles%3Fkev%3D1" {
		t.Fatalf("HX-Redirect : %q", got)
	}
	rec = c.do(http.MethodGet, "/status", nil, map[string]string{"HX-Request": "true", "HX-Current-URL": "https://ailleurs.example/x"})
	if got := rec.Header().Get("HX-Redirect"); got != pathLogin {
		t.Fatalf("HX-Redirect vers une page d'un autre site : %q", got)
	}

	// Une adresse de retour étrangère est ignorée.
	srv.PasswordFallback = true
	basic := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("argonis:secret"))}
	for next, want := range map[string]string{"/failles?kev=1": "/failles?kev=1", "//evil.example/x": "/", "/\\evil.example": "/", "https://evil.example": "/"} {
		d := newClient(t, h)
		rec := d.do(http.MethodGet, pathBasic+"?suite="+url.QueryEscape(next), nil, basic)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
			t.Errorf("retour %q : %d %q", next, rec.Code, rec.Header().Get("Location"))
		}
	}
}

func TestLocalPath(t *testing.T) {
	for in, want := range map[string]string{
		"/vulns/CVE-1?a=b":        "/vulns/CVE-1?a=b",
		"/":                       "/",
		"":                        "/",
		"failles":                 "/",
		"//evil.example":          "/",
		"/\\evil.example":         "/",
		"/x\\y":                   "/",
		"https://evil.example/":   "/",
		"/a\tb":                   "/",
		"/connexion":              "/",
		"/connexion/mot-de-passe": "/",
		"/connexionx":             "/connexionx",
	} {
		if got := localPath(in); got != want {
			t.Errorf("localPath(%q) = %q, attendu %q", in, got, want)
		}
	}
}

func TestCeremoniesPerAddress(t *testing.T) {
	var a authState
	mine, err := a.put(ceremony{kind: kindLogin, from: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	// Une rafale d'une autre adresse n'évince que ses propres cérémonies.
	for range 3 * maxCeremonies {
		if _, err := a.put(ceremony{kind: kindLogin, from: limitKey("2001:db8::" + strconv.Itoa(len(a.ceremonies)))}); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(a.ceremonies); n != 1+maxCeremoniesPerIP {
		t.Fatalf("%d cérémonies gardées", n)
	}
	if _, ok := a.take(mine, kindLogin); !ok {
		t.Fatal("la cérémonie de l'utilisateur a été évincée")
	}
}

func TestRateLimitIPv6Prefix(t *testing.T) {
	var a authState
	for i := range maxFails {
		a.fail("2001:db8:1:2::" + strconv.Itoa(i+1))
	}
	if a.blocked("2001:db8:1:2:ffff::9") == 0 {
		t.Fatal("une autre adresse du même /64 contourne la limite")
	}
	if a.blocked("2001:db8:1:3::1") != 0 || a.blocked("192.0.2.1") != 0 {
		t.Fatal("un autre préfixe est bloqué")
	}
	for range maxFails {
		a.fail("198.51.100.1")
	}
	if a.blocked("198.51.100.2") != 0 {
		t.Fatal("IPv4 : une adresse voisine est bloquée")
	}
}

// Une rafale venue de nombreux /64 n'évince pas la connexion en cours du propriétaire.
func TestCeremonyFloodFromManyPrefixes(t *testing.T) {
	var a authState
	mine, err := a.put(ceremony{kind: kindLogin, from: limitKey("192.0.2.1")})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 * maxCeremonies {
		ip := fmt.Sprintf("2001:db8:%x::%d", i/maxCeremoniesPerIP, i%maxCeremoniesPerIP+1)
		if _, err := a.put(ceremony{kind: kindLogin, from: limitKey(ip)}); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(a.ceremonies); n > maxCeremonies {
		t.Fatalf("%d cérémonies gardées", n)
	}
	if _, ok := a.take(mine, kindLogin); !ok {
		t.Fatal("la cérémonie de l'utilisateur a été évincée par la rafale")
	}
}

// Un balayage d'adresses ne fait pas grossir sans fin la table des échecs (chaque échec la
// parcourait en entier : coût quadratique), et les adresses en trop restent limitées.
func TestFailTableBounded(t *testing.T) {
	var a authState
	for i := range 4 * maxTracked {
		a.fail(fmt.Sprintf("2001:db8:%x:%x::1", i>>16, i&0xffff))
	}
	if n := len(a.fails); n > maxTracked+1 {
		t.Fatalf("%d adresses suivies", n)
	}
	if a.blocked("2001:db8:0:ffff::1") == 0 {
		t.Fatal("une adresse en trop du même /48 échappe à la limite")
	}
	// Ce /48 en débordement ne bloque ni un autre /48, ni une adresse IPv4.
	if a.blocked("2001:db8:1:1::1") != 0 || a.blocked("198.51.100.7") != 0 {
		t.Fatal("le débordement d'un /48 bloque les autres adresses")
	}
	for range maxFails {
		a.fail("198.51.100.7")
	}
	if a.blocked("198.51.100.200") == 0 || a.blocked("198.51.101.1") != 0 {
		t.Fatal("en débordement, une adresse IPv4 compte pour son /24, et seulement lui")
	}
}

// sessionOf renvoie l'identifiant public de la session ouverte depuis ip.
func sessionOf(t *testing.T, st *store.Store, ip string) string {
	t.Helper()
	ss, err := st.WebSessions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range ss {
		if s.RemoteAddr == ip {
			return s.ID
		}
	}
	t.Fatalf("aucune session depuis %s : %+v", ip, ss)
	return ""
}

func TestSessionsListAndClose(t *testing.T) {
	srv, st := authServer(t, "secret", false)
	srv.PasswordFallback = true
	h := srv.Handler()
	a := newAuthenticator(t)

	c := newClient(t, h) // passkey, 192.0.2.10
	code, _, _ := st.CreatePasskeyCode(t.Context(), time.Minute)
	if s, out := c.enroll(a, code, "Portable"); s != http.StatusOK {
		t.Fatalf("enregistrement : %d %v", s, out)
	}
	d := newClient(t, h) // passkey, autre navigateur
	d.ip = "192.0.2.20"
	if s, out := d.login(a); s != http.StatusOK {
		t.Fatalf("connexion : %d %v", s, out)
	}
	o := newClient(t, h) // mot de passe de secours
	o.ip = "192.0.2.30"
	basic := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("argonis:secret")), "Accept": "text/html"}
	if rec := o.do(http.MethodGet, pathBasic, nil, basic); rec.Code != http.StatusSeeOther {
		t.Fatalf("session par mot de passe : %d", rec.Code)
	}

	page := c.page("/parametres?tab=acces").Body.String()
	for _, want := range []string{"192.0.2.20", "192.0.2.30", "cette session", "Fermer les 2 autres sessions"} {
		if !strings.Contains(page, want) {
			t.Fatalf("page Accès sans %q", want)
		}
	}

	// Une session par mot de passe ne ferme pas celles des autres.
	o.do(http.MethodPost, "/sessions/"+sessionOf(t, st, d.ip)+"/fermer", nil, nil)
	o.do(http.MethodPost, "/sessions/autres/fermer", nil, nil)
	if rec := d.page("/failles"); rec.Code != http.StatusOK {
		t.Fatalf("session fermée par un mot de passe : %d", rec.Code)
	}

	// Une session par passkey ferme une autre session…
	c.do(http.MethodPost, "/sessions/"+sessionOf(t, st, d.ip)+"/fermer", nil, nil)
	if rec := d.page("/failles"); rec.Code != http.StatusSeeOther {
		t.Fatalf("session fermée encore valable : %d", rec.Code)
	}
	// … puis toutes les autres, sans fermer la sienne.
	c.do(http.MethodPost, "/sessions/autres/fermer", nil, nil)
	if rec := o.page("/failles"); rec.Code != http.StatusSeeOther {
		t.Fatalf("session par mot de passe encore valable : %d", rec.Code)
	}
	if rec := c.page("/failles"); rec.Code != http.StatusOK {
		t.Fatalf("la session courante a été fermée : %d", rec.Code)
	}
	// Fermer la sienne, c'est se déconnecter.
	if rec := c.do(http.MethodPost, "/sessions/"+sessionOf(t, st, c.ip)+"/fermer", nil, nil); rec.Header().Get("HX-Redirect") == "" {
		t.Fatalf("déconnexion sans redirection : %v", rec.Header())
	}
	if rec := c.page("/failles"); rec.Code != http.StatusSeeOther {
		t.Fatalf("après déconnexion : %d", rec.Code)
	}
}

// Le domaine des passkeys déclaré dans les réglages ne peut pas être perdu en silence : des
// réglages illisibles gardent le mot de passe coupé au lieu de le rouvrir.
func TestUnreadableSettingsKeepPasswordCut(t *testing.T) {
	srv, st := authServer(t, "secret", false)
	ctx := t.Context()
	if _, err := settings.Apply(ctx, st, srv.Fallback, settings.Change{Set: map[string]string{"alerts.dashboard_url": "https://argonis.exemple.fr"}}); err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	c := newClient(t, h)
	c.host = "argonis.exemple.fr"
	code, _, _ := st.CreatePasskeyCode(ctx, time.Minute)
	if s, out := c.enroll(newAuthenticator(t), code, "portable"); s != http.StatusOK {
		t.Fatalf("enregistrement : %d %v", s, out)
	}
	if err := st.SetMeta(ctx, settings.MetaKey, "{illisible"); err != nil {
		t.Fatal(err)
	}
	srv.forgetPasskeys()
	o := newClient(t, h)
	o.host = "192.0.2.1:8484"
	if rec := o.do(http.MethodGet, "/failles", nil, basicHdr("secret")); rec.Code == http.StatusOK {
		t.Fatal("mot de passe rouvert par des réglages illisibles")
	}
}

// L'adresse du client ne se lit dans X-Forwarded-For que derrière un proxy de confiance, en
// partant de la fin et en sautant les proxys : ce que le client y écrit lui-même ne compte pas.
func TestClientIPBehindProxies(t *testing.T) {
	srv, _ := authServer(t, "", false)
	trusted, err := netlimit.ParsePrefixes("172.16.0.0/12")
	if err != nil {
		t.Fatal(err)
	}
	srv.TrustedProxies = trusted
	for _, c := range []struct{ remote, xff, want string }{
		{"203.0.113.9:1", "198.51.100.1", "203.0.113.9"},                      // pas un proxy : en-tête ignoré
		{"172.18.0.5:1", "198.51.100.1", "198.51.100.1"},                      // Traefik dans Docker
		{"172.18.0.5:1", "6.6.6.6, 198.51.100.1, 172.18.0.2", "198.51.100.1"}, // deux proxys, client menteur
		{"127.0.0.1:1", "198.51.100.1", "198.51.100.1"},                       // proxy local
		{"192.168.1.20:1", "198.51.100.1", "192.168.1.20"},                    // privée mais pas déclarée
		{"172.18.0.5:1", "", "172.18.0.5"},
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if got := srv.clientIP(r); got != c.want {
			t.Errorf("%s + %q : %s, attendu %s", c.remote, c.xff, got, c.want)
		}
	}
}

// Sans passkey ni mot de passe, un dashboard qui n'écoute qu'en local entre sans connexion par
// un tunnel SSH, mais pas par un proxy inverse de la machine (Caddy), qui sert n'importe qui.
func TestOpenOnlyWithoutProxy(t *testing.T) {
	srv, _ := authServer(t, "", false)
	h := srv.Handler()
	for _, c := range []struct {
		name, header string
		open         bool
	}{
		{"tunnel SSH", "", true},
		{"Caddy", "X-Forwarded-For", false},
		{"nginx", "X-Real-Ip", false},
		{"Forwarded", "Forwarded", false},
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/parametres", http.NoBody)
		r.RemoteAddr = "127.0.0.1:5000"
		r.Header.Set("Accept", "text/html")
		if c.header != "" {
			r.Header.Set(c.header, "203.0.113.9")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if open := rec.Code == http.StatusOK; open != c.open {
			t.Errorf("%s : HTTP %d (ouvert attendu : %v)", c.name, rec.Code, c.open)
		}
	}
}
