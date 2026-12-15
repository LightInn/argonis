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

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/impact"
	"github.com/LightInn/argonis/internal/link"
	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/relevance"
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
	// NoSelfUpdate masque la mise à jour par le dashboard (déploiement géré par Flux, Helm…).
	NoSelfUpdate bool
	Fallback     config.Config // réglages par défaut affichés tant que le collecteur n'a rien publié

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
	for _, page := range []string{"index", "projets", "failles", "settings", "target", "vuln", "bumps"} {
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
	mux.HandleFunc("GET /{$}", s.overview)
	mux.HandleFunc("GET /projets", s.projets)
	mux.HandleFunc("GET /failles", s.failles)
	mux.HandleFunc("GET /parametres", s.settingsPage)
	mux.HandleFunc("GET /parametres/panel", s.settingsPanelGet)
	mux.HandleFunc("POST /parametres", s.saveSettings)
	mux.HandleFunc("POST /parametres/destinations/{action}", s.webhookAction)
	mux.HandleFunc("GET /findings", s.findings)
	mux.HandleFunc("GET /status", s.status)
	mux.HandleFunc("POST /scan", s.requestScan)
	mux.HandleFunc("GET /update", s.updateStatus)
	mux.HandleFunc("GET /bumps", s.bumpsPage)
	mux.HandleFunc("POST /bumps/check", s.requestBumpCheck)
	mux.HandleFunc("POST /bumps/ignore", s.ignoreBump)
	mux.HandleFunc("POST /update", func(w http.ResponseWriter, r *http.Request) {
		if s.NoSelfUpdate {
			http.Error(w, "mise à jour gérée par le déploiement (Flux, Helm…)", http.StatusNotFound)
			return
		}
		s.requestUpdate(w, r)
	})
	mux.HandleFunc("POST /nodes/token", s.createToken)
	mux.HandleFunc("GET /devices", s.devicesFragment)
	mux.HandleFunc("POST /devices/pair", s.pairDevice)
	mux.HandleFunc("POST /devices/pair/close", s.closePair)
	mux.HandleFunc("POST /devices/{id}/{action}", s.deviceAction)
	mux.HandleFunc("GET /targets/{id}", s.target)
	mux.HandleFunc("POST /targets/{id}/criticality", s.setCriticality)
	mux.HandleFunc("POST /targets/{id}/origin", s.setOrigin)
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
	Run     *runView // analyse en cours
}

// runView est l'état affiché d'une analyse en cours.
type runView struct {
	Steps   []stepView
	Label   string // texte de l'étape en cours
	Detail  string // image ou paquet en cours
	Percent int    // avancement de l'étape, -1 si indéterminé
	Overall int    // avancement global, 0 à 100
	Elapsed time.Duration
	Quiet   time.Duration // temps depuis le dernier signe de vie
	Stalled bool
}

type stepView struct {
	Label string
	State string // done, active, todo
}

type stepDef struct{ phase, label string }

var fullSteps = []stepDef{
	{"coolify", "Coolify"}, {"host", "Hôte"}, {"images", "Images"},
	{"osv", "Correspondance OSV"}, {"vulns", "Téléchargement des fiches"}, {"link", "Analyse des résultats"}, {"intel", "KEV / EPSS"},
}

func newRunView(sc store.Scan, now time.Time) *runView {
	defs := fullSteps
	if sc.Kind == "match" {
		defs = fullSteps[3:]
	}
	cur := -1
	for i, d := range defs {
		if d.phase == sc.Phase {
			cur = i
		}
	}
	v := &runView{Percent: -1, Elapsed: now.Sub(sc.StartedAt).Round(time.Second), Detail: sc.Detail}
	for i, d := range defs {
		st := "todo"
		if cur >= 0 && i < cur {
			st = "done"
		} else if i == cur {
			st = "active"
		}
		v.Steps = append(v.Steps, stepView{d.label, st})
	}
	switch {
	case cur < 0:
		v.Label = "Démarrage…"
	case sc.Phase == "images":
		v.Label = fmt.Sprintf("Analyse des images : %d sur %d", sc.Done+1, sc.Total)
	case sc.Phase == "osv":
		v.Label = fmt.Sprintf("Interrogation d'OSV pour %d paquets", sc.Total)
	case sc.Phase == "vulns":
		if sc.Total == 0 {
			v.Label = "Aucune fiche à télécharger : toutes sont à jour"
		} else {
			v.Label = fmt.Sprintf("Fiches téléchargées : %d sur %d (seules les fiches nouvelles ou modifiées)", sc.Done, sc.Total)
		}
	case sc.Phase == "link":
		v.Label = fmt.Sprintf("Rattachement aux paquets : %d sur %d", sc.Done, sc.Total)
	default:
		v.Label = defs[cur].label + "…"
	}
	if sc.Total > 0 && sc.Phase != "osv" {
		v.Percent = min(100, sc.Done*100/sc.Total)
	}
	if cur >= 0 {
		frac := 0.0
		if v.Percent >= 0 {
			frac = float64(v.Percent) / 100
		}
		v.Overall = int((float64(cur) + frac) * 100 / float64(len(defs)))
	}
	last := sc.ProgressAt
	if last.IsZero() {
		last = sc.StartedAt
	}
	v.Quiet = now.Sub(last).Round(time.Second)
	// Une étape longue sans compteur (image volumineuse, appel OSV) reste normale ;
	// au-delà de 10 minutes sans nouvelle, le collecteur est sans doute bloqué.
	v.Stalled = v.Quiet > 10*time.Minute
	return v
}

func (s *Server) statusData(r *http.Request) (statusData, error) {
	var d statusData
	scans, err := s.Store.Scans(r.Context(), 5)
	if err != nil {
		return d, err
	}
	for i := range scans {
		if scans[i].Status == "running" {
			if !d.Running {
				d.Run = newRunView(scans[i], time.Now())
			}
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
	Resolved     []store.Resolved
	Version      string
	Devices      devicesData
	Nodes        []store.Node
	Join         JoinInfo
	Overview     store.Overview
	Status       statusData
	Update       updateData
	NoSelfUpdate bool
	Groups       []targetGroup
	Filter       store.FindingFilter
	Findings     []store.Finding
	Now          time.Time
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
		Relevance:   relevanceParam(q.Get("relevance")),
		Limit:       300,
	}
	if d, err := strconv.Atoi(q.Get("since")); err == nil && d > 0 && d <= 365 {
		f.Since = time.Now().AddDate(0, 0, -d)
	}
	if store.MinPriority(f.Priority) == 0 {
		f.Priority = ""
	}
	if osv.SeverityRank(f.Severity) >= len(osv.Severities) {
		f.Severity = ""
	}
	return f
}

// relevanceParam traduit le paramètre d'URL : par défaut seules les failles pertinentes
// sont listées ; « all » les montre toutes.
func relevanceParam(v string) string {
	switch v {
	case "all":
		return ""
	case "noise", relevance.Unlikely, relevance.Unused:
		return v
	}
	return relevance.Relevant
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
	Tab         string
	Version     string
	Criticality string
	OriginSet   string // origine fixée à la main ("" : détection automatique)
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
	ov, err := s.Store.OriginOverride(r.Context(), t.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, "target", "layout", targetData{Tab: "projets", Version: s.Version, Criticality: crit, OriginSet: ov, Target: t, Filter: f, Findings: fs, Now: time.Now()})
}

type vulnData struct {
	Tab      string
	Version  string
	Impact   impact.Tag
	Status   string // alerte, ouverte, patchée
	Affected []affectedPkg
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
	aff := affectedOf(v.Raw)
	fixed := ""
	for _, a := range aff {
		if len(a.Fixed) > 0 {
			fixed = a.Fixed[0]
		}
	}
	for _, f := range fs {
		if f.Fixed != "" {
			fixed = f.Fixed
		}
	}
	s.render(w, "vuln", "layout", vulnData{Tab: "failles", Version: s.Version, Vuln: v, Filter: f, Findings: fs, Now: time.Now(),
		Impact: impact.Classify(v.ID, v.Summary, v.Details), Status: impact.Status(v.CVEs, fixed), Affected: aff})
}

// ---- Fonctions des gabarits ----

var funcs = template.FuncMap{
	"cell":           cellOf,
	"originLabel":    store.OriginLabel,
	"criticalities":  func() []string { return []string{store.CriticalityHigh, store.CriticalityNormal, store.CriticalityLow} },
	"statusLabel":    store.StatusLabel,
	"statuses":       func() []string { return store.Statuses },
	"relevanceLabel": relevance.Label,
	"basisLabel": func(b string) string {
		if b == relevance.Detected {
			return "constaté"
		}
		return "supposé"
	},
	"isNoiseView": func(r string) bool { return r == "noise" || r == relevance.Unlikely || r == relevance.Unused },
	"noiseGroups": noiseGroups,
	"sub":         func(a, b int) int { return a - b },
	"lower":       strings.ToLower,
	"impactLabel": func(code string) string {
		for _, t := range impact.All {
			if t.Code == code {
				return t.Label
			}
		}
		return ""
	},
	"sinceDays":  func(t time.Time) int { return int(time.Since(t).Hours()/24 + 0.5) },
	"feedNames":  func() []string { return []string{"kev", "epss"} },
	"upper":      strings.ToUpper,
	"priorities": func() []string { return []string{store.PriorityUrgent, store.PriorityHigh, store.PriorityMedium} },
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
	"dur":        dur,
	"since":      scanDuration,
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

// dur écrit une durée en français court : "45 s", "3 min 05 s", "2 h 10 min".
func dur(d time.Duration) string {
	d = d.Round(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d min %02d s", int(d.Minutes()), int(d.Seconds())%60)
	default:
		return fmt.Sprintf("%d h %02d min", int(d.Hours()), int(d.Minutes())%60)
	}
}

func scanDuration(sc *store.Scan) time.Duration {
	if sc == nil || sc.FinishedAt.IsZero() {
		return 0
	}
	return sc.FinishedAt.Sub(sc.StartedAt)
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
