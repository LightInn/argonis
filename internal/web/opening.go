package web

import (
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Opening sert le dashboard tant que sa base n'est pas ouverte : le processus écoute dès son
// lancement, même si le collecteur tient la base (mise à niveau) ou si l'ouverture échoue.
// /healthz répond tout de suite (en-tête X-Argonis-State: ouverture), le style et les icônes
// sont servis, et toute autre adresse reçoit une page d'attente sobre qui se recharge seule,
// avec la cause du dernier échec. Elle ne lit rien : ni base, ni session.
type Opening struct {
	version string
	page    *template.Template
	static  http.Handler

	mu    sync.Mutex
	cause string
	retry time.Time
}

// NewOpening prépare la page d'attente.
func NewOpening(version string) (*Opening, error) {
	t, err := parsePage(pageAttente, func() bool { return false })
	if err != nil {
		return nil, err
	}
	static, _ := fs.Sub(staticFS, "static")
	return &Opening{version: version, page: t, static: http.FileServerFS(static)}, nil
}

// Failed note l'échec d'un essai : cause lisible (sans chemin ni détail interne, la page est
// publique) et date du prochain essai.
func (o *Opening) Failed(cause string, retry time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.cause, o.retry = cause, retry
}

// Cause : le dernier échec noté (vide : l'ouverture est en cours).
func (o *Opening) Cause() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.cause
}

func (o *Opening) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	switch {
	case r.URL.Path == pathHealthz:
		h.Set("X-Argonis-Version", o.version)
		h.Set("X-Argonis-State", "ouverture")
		if c := o.Cause(); c != "" {
			h.Set("X-Argonis-Cause", c)
		}
		_, _ = io.WriteString(w, "ok\n")
	case strings.HasPrefix(r.URL.Path, "/static/") && r.Method == http.MethodGet:
		http.StripPrefix("/static", o.static).ServeHTTP(w, r)
	default:
		o.wait(w)
	}
}

func (o *Opening) wait(w http.ResponseWriter) {
	o.mu.Lock()
	d := waitData{Tab: pageAttente, Version: o.version, Opening: true, Cause: o.cause}
	if o.cause != "" {
		d.Retry = "dans " + max(time.Until(o.retry).Round(time.Second), 0).String()
	}
	o.mu.Unlock()
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Retry-After", "3")
	h.Set("Refresh", "3")
	w.WriteHeader(http.StatusServiceUnavailable)
	if err := o.page.ExecuteTemplate(w, "layout", d); err != nil {
		slog.Error("rendu", "page", pageAttente, "erreur", err)
	}
}
