// Package web sert le dashboard : HTML rendu côté serveur et htmx.
// Il tourne sous un utilisateur sans privilèges et ne fait que lire la base,
// à l'exception des demandes d'analyse transmises au collecteur.
package web

import (
	"crypto/subtle"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/link"
	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Server est le serveur HTTP du dashboard.
type Server struct {
	Store    *store.Store
	Password string // vide : pas d'authentification (écoute locale ou VPN conseillée)
	Version  string
	Join     JoinInfo
	API      APIInfo

	pages map[string]*template.Template
}

// JoinInfo décrit le lien avec les secondaires, pour afficher la commande d'ajout.
type JoinInfo struct {
	Enabled bool
	URL     string // adresse du lien vue des secondaires
	Pin     string // empreinte du certificat
}

// APIInfo décrit l'API des appareils, pour construire le QR code d'appairage.
type APIInfo struct {
	Enabled  bool
	URL      string
	Pin      string
	Instance string
}

// InstallScript est l'adresse du script d'installation.
const InstallScript = "https://raw.githubusercontent.com/LightInn/argonis/main/install.sh"

// JoinCommand renvoie la commande à coller sur une nouvelle machine, sans question.
func JoinCommand(url, token string) string {
	cmd := "curl -fsSL " + InstallScript + " | sudo sh -s -- secondaire --token " + token
	if t, err := link.ParseToken(token); err == nil && t.URL == "" {
		cmd += " --join " + url
	}
	return cmd
}

// placeholder indique une adresse du principal non configurée.
func placeholder(url string) bool { return strings.Contains(url, "ADRESSE-DU-PRINCIPAL") }

// New prépare le serveur et ses gabarits.
func New(st *store.Store, password, version string) (*Server, error) {
	s := &Server{Store: st, Password: password, Version: version, pages: map[string]*template.Template{}}
	for _, page := range []string{"index", "target", "vuln"} {
		t, err := template.New("").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/partials.html", "templates/"+page+".html")
		if err != nil {
			return nil, err
		}
		s.pages[page] = t
	}
	// Les fragments htmx n'ont besoin que des partiels.
	t, err := template.New("").Funcs(funcs).ParseFS(templateFS, "templates/partials.html")
	if err != nil {
		return nil, err
	}
	s.pages["partials"] = t
	return s, nil
}

// Handler renvoie le routeur complet.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", cacheStatic(http.FileServerFS(static))))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	mux.HandleFunc("GET /{$}", s.index)
	mux.HandleFunc("GET /findings", s.findings)
	mux.HandleFunc("GET /status", s.status)
	mux.HandleFunc("POST /scan", s.requestScan)
	mux.HandleFunc("POST /nodes/token", s.createToken)
	mux.HandleFunc("GET /devices", s.devicesFragment)
	mux.HandleFunc("POST /devices/pair", s.pairDevice)
	mux.HandleFunc("POST /devices/{id}/{action}", s.deviceAction)
	mux.HandleFunc("GET /targets/{id}", s.target)
	mux.HandleFunc("POST /targets/{id}/criticality", s.setCriticality)
	mux.HandleFunc("POST /triage", s.setTriage)
	mux.HandleFunc("GET /vulns/{id}", s.vuln)
	return s.secure(mux)
}

// secure ajoute les en-têtes de sécurité et l'authentification optionnelle.
func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		if s.Password != "" && r.URL.Path != "/healthz" {
			_, pass, ok := r.BasicAuth()
			if !ok || subtle.ConstantTimeCompare([]byte(pass), []byte(s.Password)) != 1 {
				h.Set("WWW-Authenticate", `Basic realm="Argonis", charset="UTF-8"`)
				http.Error(w, "authentification requise", http.StatusUnauthorized)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func cacheStatic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) render(w http.ResponseWriter, page, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.pages[page].ExecuteTemplate(w, name, data); err != nil {
		slog.Error("rendu", "page", page, "erreur", err)
	}
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "introuvable", http.StatusNotFound)
		return
	}
	slog.Error("requête", "erreur", err)
	http.Error(w, "erreur interne", http.StatusInternalServerError)
}

// ---- Statut des analyses ----

type statusData struct {
	Last    *store.Scan
	Pending bool
	Running bool
}

func (s *Server) statusData(r *http.Request) (statusData, error) {
	var d statusData
	scans, err := s.Store.Scans(r.Context(), 5)
	if err != nil {
		return d, err
	}
	for i := range scans {
		if scans[i].Status == "running" {
			d.Running = true
			continue
		}
		if d.Last == nil {
			d.Last = &scans[i]
		}
	}
	d.Pending, err = s.Store.PendingScanRequest(r.Context())
	return d, err
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	d, err := s.statusData(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	// Quand une analyse se termine, la page est rechargée pour afficher les nouveaux chiffres.
	if r.URL.Query().Get("was") == "busy" && !d.Running && !d.Pending {
		w.Header().Set("HX-Refresh", "true")
	}
	s.render(w, "partials", "status", d)
}

func (s *Server) requestScan(w http.ResponseWriter, r *http.Request) {
	// Exiger l'en-tête htmx bloque les envois depuis un autre site (pas de requête simple possible).
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return
	}
	if err := s.Store.RequestScan(r.Context(), "full"); err != nil {
		s.fail(w, err)
		return
	}
	s.status(w, r)
}

type tokenData struct {
	Token   string
	Install string
	Command string
	Expires time.Time
	Join    JoinInfo
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return
	}
	if !s.Join.Enabled {
		http.Error(w, "réception des secondaires désactivée", http.StatusConflict)
		return
	}
	secret, exp, err := s.Store.CreateJoinToken(r.Context(), time.Hour)
	if err != nil {
		s.fail(w, err)
		return
	}
	t := link.Token{Pin: s.Join.Pin, Secret: secret}
	if !placeholder(s.Join.URL) {
		t.URL = s.Join.URL
	}
	tok := t.String()
	s.render(w, "partials", "token", tokenData{Token: tok, Install: "curl -fsSL " + InstallScript + " | sudo sh",
		Command: JoinCommand(s.Join.URL, tok), Expires: exp, Join: s.Join})
}

// ---- Pages ----

type indexData struct {
	Resolved []store.Resolved
	Version  string
	Devices  devicesData
	Nodes    []store.Node
	Join     JoinInfo
	Overview store.Overview
	Status   statusData
	Groups   []targetGroup
	Filter   store.FindingFilter
	Findings []store.Finding
	Now      time.Time
}

type targetGroup struct {
	Title   string
	Targets []store.TargetSummary
}

func groupTargets(ts []store.TargetSummary) []targetGroup {
	groups := []targetGroup{{Title: "Hôte"}, {Title: "Applications Coolify"}, {Title: "Autres conteneurs"}, {Title: "Plateforme Coolify"}}
	for _, t := range ts {
		switch {
		case t.Kind == "host":
			groups[0].Targets = append(groups[0].Targets, t)
		case t.CoolifyUUID != "":
			groups[1].Targets = append(groups[1].Targets, t)
		case t.Platform:
			groups[3].Targets = append(groups[3].Targets, t)
		default:
			groups[2].Targets = append(groups[2].Targets, t)
		}
	}
	out := groups[:0]
	for _, g := range groups {
		if len(g.Targets) > 0 {
			out = append(out, g)
		}
	}
	return out
}

func filterFrom(q url.Values) store.FindingFilter {
	f := store.FindingFilter{
		TargetID:    q.Get("target"),
		Severity:    strings.ToUpper(q.Get("severity")),
		Query:       q.Get("q"),
		FixableOnly: q.Get("fixable") == "1",
		KEVOnly:     q.Get("kev") == "1",
		Priority:    q.Get("priority"),
		Dismissed:   q.Get("dismissed") == "1",
		Limit:       300,
	}
	if store.MinPriority(f.Priority) == 0 {
		f.Priority = ""
	}
	if osv.SeverityRank(f.Severity) >= len(osv.Severities) {
		f.Severity = ""
	}
	return f
}

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	ov, err := s.Store.Overview(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	st, err := s.statusData(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	nodes, err := s.Store.Nodes(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	devs, err := s.devicesData(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	f := filterFrom(r.URL.Query())
	fs, err := s.Store.Findings(r.Context(), f)
	if err != nil {
		s.fail(w, err)
		return
	}
	resolved, err := s.Store.ResolvedTriage(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, "index", "layout", indexData{Resolved: resolved,
		Version: s.Version, Devices: devs, Nodes: nodes, Join: s.Join, Overview: ov, Status: st, Groups: groupTargets(ov.Targets),
		Filter: f, Findings: fs, Now: time.Now(),
	})
}

type findingsData struct {
	Filter   store.FindingFilter
	Findings []store.Finding
	Now      time.Time
}

func (s *Server) findings(w http.ResponseWriter, r *http.Request) {
	f := filterFrom(r.URL.Query())
	fs, err := s.Store.Findings(r.Context(), f)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, "partials", "findings", findingsData{Filter: f, Findings: fs, Now: time.Now()})
}

type targetData struct {
	Version     string
	Criticality string
	Target      store.TargetSummary
	Filter      store.FindingFilter
	Findings    []store.Finding
	Now         time.Time
}

func (s *Server) target(w http.ResponseWriter, r *http.Request) {
	t, err := s.Store.TargetSummary(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	q := r.URL.Query()
	q.Set("target", t.ID)
	f := filterFrom(q)
	fs, err := s.Store.Findings(r.Context(), f)
	if err != nil {
		s.fail(w, err)
		return
	}
	crit, err := s.Store.Criticality(r.Context(), t.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, "target", "layout", targetData{Version: s.Version, Criticality: crit, Target: t, Filter: f, Findings: fs, Now: time.Now()})
}

type vulnData struct {
	Version  string
	Vuln     store.Vuln
	Filter   store.FindingFilter
	Findings []store.Finding
	Now      time.Time
}

func (s *Server) vuln(w http.ResponseWriter, r *http.Request) {
	v, err := s.Store.GetVuln(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	f := store.FindingFilter{VulnID: v.ID, Limit: 1000}
	fs, err := s.Store.Findings(r.Context(), f)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, "vuln", "layout", vulnData{Version: s.Version, Vuln: v, Filter: f, Findings: fs, Now: time.Now()})
}

// ---- Fonctions des gabarits ----

var funcs = template.FuncMap{
	"cell":          cellOf,
	"criticalities": func() []string { return []string{store.CriticalityHigh, store.CriticalityNormal, store.CriticalityLow} },
	"statusLabel":   store.StatusLabel,
	"statuses":      func() []string { return store.Statuses },
	"feedNames":     func() []string { return []string{"kev", "epss"} },
	"upper":         strings.ToUpper,
	"priorities":    func() []string { return []string{store.PriorityUrgent, store.PriorityHigh, store.PriorityMedium} },
	"percent": func(f float64) string {
		if f < 0.1 {
			return strconv.FormatFloat(f*100, 'f', 1, 64) + " %"
		}
		return strconv.FormatFloat(f*100, 'f', 0, 64) + " %"
	},
	"sevClass": func(s string) string { return "sev-" + strings.ToLower(s) },
	"sevLabel": func(s string) string {
		switch s {
		case osv.Critical:
			return "Critique"
		case osv.High:
			return "Haute"
		case osv.Medium:
			return "Moyenne"
		case osv.Low:
			return "Basse"
		}
		return "Inconnue"
	},
	"ago":        ago,
	"isNew":      func(t, now time.Time) bool { return !t.IsZero() && now.Sub(t) < 24*time.Hour },
	"silent":     func(n store.Node, now time.Time) bool { return n.Silent(now) },
	"hasPrefix":  strings.HasPrefix,
	"join":       strings.Join,
	"pathEsc":    url.PathEscape,
	"date":       func(t time.Time) string { return t.Local().Format("02/01/2006 15:04") },
	"score":      func(f float64) string { return fmt.Sprintf("%.1f", f) },
	"severities": func() []string { return osv.Severities },
	"safeURL": func(u string) template.URL {
		if strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://") {
			return template.URL(u)
		}
		return "#"
	},
	"linkFQDN": func(fqdn string) string {
		// Coolify stocke une liste séparée par des virgules ; on garde la première.
		first, _, _ := strings.Cut(fqdn, ",")
		return strings.TrimSpace(first)
	},
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "jamais"
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "à l'instant"
	case d < time.Hour:
		return fmt.Sprintf("il y a %d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("il y a %d h", int(d.Hours()))
	default:
		return fmt.Sprintf("il y a %d j", int(d.Hours()/24))
	}
}
