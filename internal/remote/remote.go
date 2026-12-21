// Package remote sert l'API de lecture des appareils appairés (application desktop).
//
// Accès : un appareil s'appaire avec un code à usage unique (QR code), envoie sa clé
// publique age générée sur place, puis un humain confirme dans le dashboard en
// comparant un code à 6 chiffres. Chaque session s'ouvre par un défi chiffré pour
// cette clé : seul le détenteur de la clé privée peut y répondre. L'API ne sert que
// des synthèses, jamais les inventaires bruts ni les secrets.
package remote

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"filippo.io/age"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/store"
)

// Codes d'erreur stables, pour que le client réagisse sans lire le texte.
const (
	CodeInvalid      = "invalid_request"
	CodeInvalidCode  = "invalid_code"
	CodeExpired      = "expired"
	CodePending      = "pending"
	CodeRejected     = "rejected"
	CodeRevoked      = "revoked"
	CodeUnauthorized = "unauthorized"
	CodeNotFound     = "not_found"
	CodeRateLimited  = "rate_limited"
	CodeInternal     = "internal"
	CodeStale        = "stale"
	CodeNoHook       = "no_destination"
)

// Server est l'API distante.
type Server struct {
	Store    *store.Store
	Instance string // nom affiché par l'application
	Version  string
	Fallback config.Config // valeurs affichées tant que le collecteur n'a pas publié ses réglages

	limiter limiter
}

// Handler renvoie les routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/pair", s.limited(s.pair))
	mux.HandleFunc("GET /api/v1/pair/{id}", s.limited(s.pairStatus))
	mux.HandleFunc("DELETE /api/v1/pair/{id}", s.auth(s.forget))
	mux.HandleFunc("POST /api/v1/session/challenge", s.limited(s.challenge))
	mux.HandleFunc("POST /api/v1/session", s.limited(s.openSession))
	mux.HandleFunc("DELETE /api/v1/session", s.auth(s.closeSession))
	mux.HandleFunc("GET /api/v1/summary", s.auth(s.summary))
	mux.HandleFunc("GET /api/v1/findings", s.auth(s.findings))
	mux.HandleFunc("GET /api/v1/vulns/{id}", s.auth(s.vuln))
	mux.HandleFunc("GET /api/v1/remediation", s.auth(s.remediation))
	mux.HandleFunc("GET /api/v1/announcements", s.auth(s.announcements))
	mux.HandleFunc("POST /api/v1/triage", s.auth(s.triage))
	mux.HandleFunc("GET /api/v1/actions", s.auth(s.actions))
	mux.HandleFunc("POST /api/v1/actions/open-pr", s.auth(s.openPR))
	mux.HandleFunc("POST /api/v1/actions/decision", s.auth(s.actionDecision))
	mux.HandleFunc("GET /api/v1/actions/open-pr", s.auth(s.openPRStatus))
	mux.HandleFunc("GET /api/v1/history", s.auth(s.history))
	mux.HandleFunc("GET /api/v1/intrusion", s.auth(s.intrusion))
	mux.HandleFunc("POST /api/v1/intrusion/validate", s.auth(s.intrusionValidate))
	mux.HandleFunc("POST /api/v1/intrusion/triage", s.auth(s.intrusionTriage))
	mux.HandleFunc("GET /api/v1/settings", s.auth(s.getSettings))
	mux.HandleFunc("PATCH /api/v1/settings", s.auth(s.patchSettings))
	mux.HandleFunc("POST /api/v1/settings/test-alert", s.auth(s.testAlert))
	mux.HandleFunc("POST /api/v1/settings/report", s.auth(s.sendReport))
	mux.HandleFunc("POST /api/v1/settings/test-connector", s.auth(s.testConnector))
	mux.HandleFunc("POST /api/v1/settings/repo-catalog", s.auth(s.requestRepoCatalog))
	mux.HandleFunc("POST /api/v1/update", s.auth(s.requestUpdate))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Debug("réponse non envoyée", "erreur", err) // client parti entre-temps
	}
}

func fail(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{"error": msg, "code": code})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(v); err != nil {
		fail(w, http.StatusBadRequest, CodeInvalid, "requête illisible")
		return false
	}
	return true
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// ---- Appairage ----

type pairRequest struct {
	Code       string `json:"code"`
	DeviceName string `json:"device_name"`
	Recipient  string `json:"recipient"`
}

// ParseRecipient accepte une clé age hybride post-quantique (age1pq1…) ou X25519 (age1…).
func ParseRecipient(s string) (age.Recipient, bool, error) {
	if strings.HasPrefix(s, "age1pq1") {
		r, err := age.ParseHybridRecipient(s)
		return r, true, err
	}
	r, err := age.ParseX25519Recipient(s) //nolint:staticcheck // SA1019 : les appareils appairés avant les clés hybrides gardent leur clé X25519
	return r, false, err
}

func (s *Server) pair(w http.ResponseWriter, r *http.Request) {
	var req pairRequest
	if !decode(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.DeviceName)
	if name == "" || utf8.RuneCountInString(name) > 64 || !utf8.ValidString(name) {
		fail(w, http.StatusBadRequest, CodeInvalid, "nom d'appareil invalide (1 à 64 caractères)")
		return
	}
	_, pq, err := ParseRecipient(req.Recipient)
	if err != nil {
		fail(w, http.StatusBadRequest, CodeInvalid, "clé age invalide")
		return
	}
	d, err := s.Store.PairDevice(r.Context(), req.Code, name, req.Recipient, pq, clientIP(r))
	switch {
	case errors.Is(err, store.ErrBadPairCode):
		fail(w, http.StatusForbidden, CodeInvalidCode, err.Error())
		return
	case errors.Is(err, store.ErrPendingDevice):
		fail(w, http.StatusTooManyRequests, CodeRateLimited, err.Error())
		return
	case err != nil:
		s.internal(w, err)
		return
	}
	slog.Info("appareil en attente de confirmation", "appareil", d.Name, "adresse", d.RemoteAddr, "post-quantique", pq)
	writeJSON(w, http.StatusOK, map[string]string{"device_id": d.ID, "verification": d.Verification, "status": d.Status})
}

func (s *Server) pairStatus(w http.ResponseWriter, r *http.Request) {
	d, err := s.Store.GetDevice(r.Context(), r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, http.StatusNotFound, CodeNotFound, "appareil inconnu")
		return
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": d.Status})
}

func (s *Server) forget(ctx context.Context, w http.ResponseWriter, r *http.Request, deviceID string) {
	if r.PathValue("id") != deviceID {
		fail(w, http.StatusForbidden, CodeUnauthorized, "un appareil ne peut révoquer que lui-même")
		return
	}
	if err := s.Store.SetDeviceStatus(ctx, deviceID, store.DeviceRevoked); err != nil {
		s.internal(w, err)
		return
	}
	slog.Info("appareil révoqué par lui-même", "appareil", deviceID)
	writeJSON(w, http.StatusOK, map[string]string{"status": store.DeviceRevoked})
}

// ---- Sessions ----

func statusError(w http.ResponseWriter, d store.Device) {
	switch d.Status {
	case store.DevicePending:
		fail(w, http.StatusForbidden, CodePending, "appareil en attente de confirmation dans le dashboard")
	case store.DeviceRejected:
		fail(w, http.StatusForbidden, CodeRejected, "appairage refusé")
	default:
		fail(w, http.StatusForbidden, CodeRevoked, "appareil révoqué")
	}
}

func (s *Server) challenge(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceID string `json:"device_id"`
	}
	if !decode(w, r, &req) {
		return
	}
	d, err := s.Store.GetDevice(r.Context(), req.DeviceID)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, http.StatusNotFound, CodeNotFound, "appareil inconnu")
		return
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	if d.Status != store.DeviceApproved {
		statusError(w, d)
		return
	}
	rcpt, _, err := ParseRecipient(d.Recipient)
	if err != nil {
		s.internal(w, err)
		return
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		s.internal(w, err)
		return
	}
	var buf bytes.Buffer
	enc, err := age.Encrypt(&buf, rcpt)
	if err == nil {
		_, err = enc.Write(secret)
	}
	if err == nil {
		err = enc.Close()
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	id, err := s.Store.CreateChallenge(r.Context(), d.ID, base64.StdEncoding.EncodeToString(secret))
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"challenge_id": id, "ciphertext": base64.StdEncoding.EncodeToString(buf.Bytes())})
}

func (s *Server) openSession(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceID    string `json:"device_id"`
		ChallengeID string `json:"challenge_id"`
		Response    string `json:"response"`
	}
	if !decode(w, r, &req) {
		return
	}
	// Normalise l'encodage pour comparer les octets et non le texte.
	raw, err := base64.StdEncoding.DecodeString(req.Response)
	if err != nil {
		fail(w, http.StatusBadRequest, CodeInvalid, "réponse illisible")
		return
	}
	token, exp, err := s.Store.OpenSession(r.Context(), req.DeviceID, req.ChallengeID, base64.StdEncoding.EncodeToString(raw))
	switch {
	case errors.Is(err, store.ErrBadChallenge):
		fail(w, http.StatusUnauthorized, CodeExpired, err.Error())
		return
	case errors.Is(err, store.ErrNotApproved):
		fail(w, http.StatusForbidden, CodeRevoked, err.Error())
		return
	case err != nil:
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": token, "expires_at": exp.Format(time.RFC3339)})
}

func (s *Server) closeSession(ctx context.Context, w http.ResponseWriter, r *http.Request, _ string) {
	if err := s.Store.CloseSession(ctx, bearer(r)); err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "closed"})
}

func bearer(r *http.Request) string {
	t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return ""
	}
	return strings.TrimSpace(t)
}

type authedHandler func(ctx context.Context, w http.ResponseWriter, r *http.Request, deviceID string)

func (s *Server) auth(next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := bearer(r)
		if tok == "" {
			fail(w, http.StatusUnauthorized, CodeUnauthorized, "session requise")
			return
		}
		id, err := s.Store.CheckSession(r.Context(), tok)
		if errors.Is(err, store.ErrBadSession) {
			fail(w, http.StatusUnauthorized, CodeUnauthorized, err.Error())
			return
		}
		if err != nil {
			s.internal(w, err)
			return
		}
		ctx := r.Context()
		if f := r.URL.Query().Get("folder"); f != "" { // lectures restreintes à un dossier
			ctx = store.WithFolder(ctx, f)
		}
		if l := r.URL.Query().Get("label"); l != "" { // et à une étiquette
			ctx = store.WithLabel(ctx, l)
		}
		next(ctx, w, r, id)
	}
}

func (*Server) internal(w http.ResponseWriter, err error) {
	slog.Error("api distante", "erreur", err)
	fail(w, http.StatusInternalServerError, CodeInternal, "erreur interne")
}

// ---- Limitation des tentatives ----

// limiter borne les requêtes non authentifiées : 30 par minute et par adresse.
type limiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

func (l *limiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hits == nil {
		l.hits = map[string][]time.Time{}
	}
	now := time.Now()
	var kept []time.Time
	for _, t := range l.hits[ip] {
		if now.Sub(t) < time.Minute {
			kept = append(kept, t)
		}
	}
	if len(kept) >= 30 {
		l.hits[ip] = kept
		return false
	}
	l.hits[ip] = append(kept, now)
	if len(l.hits) > 10000 { // garde-fou mémoire
		l.hits = map[string][]time.Time{}
	}
	return true
}

func (s *Server) limited(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.limiter.allow(clientIP(r)) {
			w.Header().Set("Retry-After", "60")
			fail(w, http.StatusTooManyRequests, CodeRateLimited, "trop de tentatives, réessayez dans une minute")
			return
		}
		next(w, r)
	}
}

// ---- Lien d'appairage ----

// PairLink construit le lien encodé dans le QR code.
func PairLink(apiURL, pin, code, instance string) string {
	q := url.Values{}
	q.Set("v", "1")
	q.Set("url", apiURL)
	q.Set("pin", pin)
	q.Set("code", code)
	q.Set("name", instance)
	return "argonis://pair?" + q.Encode()
}

func atoiDefault(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return n
	}
	return def
}
