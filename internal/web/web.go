// Package web sert le dashboard : HTML rendu côté serveur et htmx.
// Il tourne sous un utilisateur sans privilèges et ne fait que lire la base,
// à l'exception des demandes d'analyse transmises au collecteur.
package web

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/impact"
	"github.com/LightInn/argonis/internal/link"
	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
	template "github.com/LightInn/argonis/internal/tmpl/html"
	"github.com/LightInn/argonis/internal/where"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:generate go run ./gen

// Server est le serveur HTTP du dashboard.
type Server struct {
	Store    *store.Store
	Password string // vide : pas de mot de passe (écoute locale, ou passkeys seules)
	// PasswordFallback garde le mot de passe valable une fois une passkey enregistrée
	// (ARGONIS_PASSWORD_FALLBACK). Par défaut, la première passkey le remplace.
	PasswordFallback bool
	// TrustedProxies : proxys inverses dont X-Forwarded-For donne l'adresse du client (la
	// boucle locale l'est toujours).
	TrustedProxies []netip.Prefix
	// Listen : l'adresse d'écoute du dashboard (ARGONIS_LISTEN), pour dire s'il est joignable
	// en clair hors de la machine.
	Listen string
	// Locked ferme le dashboard à qui n'a pas de session même sans passkey ni mot de passe :
	// écoute réseau, première passkey à enregistrer avec un code émis sur le serveur.
	Locked  bool
	Version string
	Join    JoinInfo
	API     APIInfo
	// NoSelfUpdate masque la mise à jour par le dashboard (déploiement géré par Flux, Helm…).
	NoSelfUpdate bool
	// Place : où tourne Argonis (config.Config.Place). Les conseils d'administration en
	// dépendent : sudo argonis… sur une machine, kubectl exec… dans un pod.
	Place    where.Place
	Fallback config.Config // réglages par défaut affichés tant que le collecteur n'a rien publié

	pages    map[string]*template.Template
	cache    pageCache
	soberC   soberCache
	recheckC recheckIndex
	auth     authState
}

// JoinInfo décrit le lien avec les secondaires, pour afficher la commande d'ajout.
type JoinInfo struct {
	Enabled bool
	URL     string // adresse du lien vue des secondaires
	Pin     string // empreinte du certificat
	// Kube : le principal tourne dans un pod (chart Helm). Le jeton se donne d'abord au chart
	// d'un autre cluster, en mode secondaire (HelmJoinCommand).
	Kube bool
}

// APIInfo décrit l'API des appareils, pour construire le QR code d'appairage.
type APIInfo struct {
	Enabled  bool
	URL      string
	Pin      string
	Instance string
}

// InstallScript est l'adresse du script d'installation.
const InstallScript = store.InstallScript

// JoinCommand renvoie la commande à coller sur une nouvelle machine, sans question.
func JoinCommand(primary, token string) string {
	cmd := "curl -fsSL " + InstallScript + " | sudo sh -s -- secondaire --token " + token
	if t, err := link.ParseToken(token); err == nil && t.URL == "" {
		cmd += " --join " + primary
	}
	return cmd
}

// ChartRef : le chart publié.
const ChartRef = "oci://ghcr.io/lightinn/charts/argonis"

// HelmJoinCommand : le chart installé en secondaire dans un autre cluster, avec le jeton. Sans
// adresse du principal dans le jeton, join.url est à compléter.
func HelmJoinCommand(primary, token string) string {
	cmd := "helm install argonis " + ChartRef + " -n argonis --create-namespace \\\n" +
		"  --set mode=secondaire --set clusterName=<nom du cluster> \\\n" +
		"  --set join.token=" + token
	if t, err := link.ParseToken(token); err == nil && t.URL == "" {
		addr := primary
		if placeholder(addr) {
			addr = "https://<adresse du principal>:8485"
		}
		cmd += " \\\n  --set join.url=" + addr
	}
	return cmd
}

// placeholder indique une adresse du principal non configurée.
func placeholder(addr string) bool { return strings.Contains(addr, "ADRESSE-DU-PRINCIPAL") }

// New prépare le serveur et ses gabarits.
func New(st *store.Store, password, version string) (*Server, error) {
	s := &Server{Store: st, Password: password, Version: version, pages: map[string]*template.Template{}}
	for _, page := range []string{"index", pageProjets, pageFailles, pageSettings, "target", "vuln", "bumps", pageLogin, pageVeille, pageIntrusions, pageHistorique, pageCorrectifs, pagePre, pageMissing, pageAttente} {
		t, err := parsePage(page, s.serverFuncs())
		if err != nil {
			return nil, err
		}
		s.pages[page] = t
	}
	// Les fragments htmx n'ont besoin que des partiels.
	t, err := template.New("").Funcs(funcs).Funcs(s.serverFuncs()).ParseFS(templateFS, "templates/partials.html", "templates/list.html")
	if err != nil {
		return nil, err
	}
	s.pages["partials"] = t
	return s, nil
}

// parsePage lit le gabarit d'une page, avec le layout et les partiels. own : les fonctions
// qui lisent l'état du serveur (serverFuncs).
func parsePage(page string, own template.FuncMap) (*template.Template, error) {
	return template.New("").Funcs(funcs).Funcs(own).
		ParseFS(templateFS, "templates/layout.html", "templates/partials.html", "templates/list.html", "templates/"+page+".html")
}

// serverFuncs : les fonctions des gabarits qui lisent l'état du serveur.
func (s *Server) serverFuncs() template.FuncMap {
	f := template.FuncMap{"sober": s.sober, "recheck": s.recheckOf, "rechecked": s.rechecked}
	maps.Copy(f, placeFuncs(func() where.Place { return s.Place })) // lu à chaque rendu : Place se règle après New
	return f
}

// placeFuncs : les fonctions des gabarits qui disent où tourne Argonis, et donc comment
// l'administrer (sudo argonis… ou kubectl exec… -- argonis…).
func placeFuncs(place func() where.Place) template.FuncMap {
	return template.FuncMap{
		"argonis":    func(args string) string { return place().Argonis(args) },
		"inPod":      func() bool { return place().InPod() },
		"onHost":     func() bool { return place().OnHost() },
		"adminWhere": func() string { return place().Admin() },
		"AdminWhere": func() string { a := place().Admin(); return strings.ToUpper(a[:1]) + a[1:] },
		"restartCmd": func() string { return place().Restart() },
		"logsCmd":    func() string { return place().Logs() },
		"kubectl":    func(args string) string { return place().Kubectl(args) },
	}
}

// Handler renvoie le routeur complet.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static := staticHandler()
	mux.Handle("GET /static/", http.StripPrefix("/static/", cacheStatic(static)))
	// Les navigateurs demandent /favicon.ico d'eux-mêmes, hors de toute page
	mux.Handle("GET /favicon.ico", static)
	for _, rt := range s.routes() {
		mux.HandleFunc(rt.pattern, byRole(rt.pattern, rt.handler))
	}
	pages := s.secure(compress(bounded(mux)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Avant toute lecture de la base (session, passkeys) : /healthz répond tout de suite,
		// même quand les connexions sont toutes prises par un calcul.
		if r.URL.Path == pathHealthz && r.Method == http.MethodGet {
			s.healthz(w)
			return
		}
		pages.ServeHTTP(w, r)
	})
}

// healthz : « ok », plus deux en-têtes pour `argonis status` (version, âge des constats
// calculés), lus en mémoire.
func (s *Server) healthz(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Argonis-Version", s.Version)
	if at := s.Store.SnapshotBuiltAt(); !at.IsZero() {
		h.Set("X-Argonis-Snapshot", at.UTC().Format(time.RFC3339))
	}
	_, _ = io.WriteString(w, "ok\n")
}

// pageWait : le plus long qu'une page attend un instantané en calcul (store.WithSnapshotWait) ;
// au-delà, elle sert le précédent, ou la page « calcul en cours » au premier démarrage.
var pageWait = 1500 * time.Millisecond

// Après une écriture du dashboard (suivi, criticité), la page suivante attend le calcul
// jusqu'à store.LocalWriteWait ; si elle a dû servir l'instantané d'avant, elle se recharge
// d'elle-même (en-tête Refresh) au lieu de montrer l'ancien état sans le dire.
func bounded(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := store.WithSnapshotWait(r.Context(), pageWait)
		next.ServeHTTP(&staleWriter{ResponseWriter: w, ctx: ctx, page: r.Method == http.MethodGet && r.Header.Get("HX-Request") == ""}, r.WithContext(ctx))
	})
}

// snapshotStale : store.SnapshotStale, remplacé dans les tests.
var snapshotStale = store.SnapshotStale

// staleWriter ajoute l'en-tête Refresh à une page servie avec un instantané en retard sur une
// écriture locale (store.SnapshotStale), au moment où ses en-têtes partent.
type staleWriter struct {
	http.ResponseWriter

	ctx     context.Context //nolint:containedctx // le contexte de la requête, lu quand les en-têtes partent
	page    bool            // page complète (GET hors htmx) : l'en-tête Refresh la recharge
	decided bool
}

func (w *staleWriter) WriteHeader(code int) {
	if !w.decided {
		w.decided = true
		if w.page && code == http.StatusOK && snapshotStale(w.ctx) {
			w.Header().Set("Refresh", "2")
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *staleWriter) Write(b []byte) (int, error) {
	if !w.decided {
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", http.DetectContentType(b))
		}
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

// Flush transmet ce qui est déjà écrit (réponses longues, flux).
func (w *staleWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// route associe un motif d'adresse à sa page ou à son action.
type route struct {
	pattern string
	handler http.HandlerFunc
}

// accessRoutes : connexion, passkeys et sessions.
func (s *Server) accessRoutes() []route {
	return []route{
		{"GET " + pathLogin, s.loginPage},
		{"GET " + pathBasic, s.passwordLogin},
		{"POST " + pathLogin + "/options", s.loginOptions},
		{"POST " + pathLogin + "/verifier", s.loginVerify},
		{"POST /deconnexion", s.logout},
		{"POST " + pathClearAccept, s.acceptClear},
		{"GET /passkeys", s.passkeysFragment},
		{"POST /passkeys/options", s.passkeyOptions},
		{"POST /passkeys/verifier", s.passkeyVerify},
		{"POST /passkeys/{id}/revoquer", s.revokePasskey},
		{"POST /passkeys/lecture", s.inviteReader},
		{"POST /sessions/autres/fermer", s.closeOtherSessions},
		{"POST /sessions/{id}/fermer", s.closeSession},
	}
}

// routes : les pages, fragments et actions du dashboard.
func (s *Server) routes() []route {
	return append(slices.Concat(s.accessRoutes(), s.settingsRoutes(), s.historyRoutes()), []route{
		{"GET /{$}", s.scoped(s.overview)},
		{"GET /projets", s.scoped(s.projets)},
		{"POST /projets/ranger", s.place},
		{"POST /projets/regles", s.adopt},
		{"GET /projets/etat.md", s.scoped(s.fleetMarkdown)},
		{"GET /projets/etat", s.scoped(s.fleetMarkdownView)},
		{"GET /projets/groupe", s.scoped(s.projetsGroupe)},
		{"GET /failles", s.scoped(s.failles)},
		{"GET /failles/export", s.scoped(s.exportFindings)},
		{"GET /veille", s.veille},
		{"GET /correctifs", s.scoped(s.correctifs)},
		{"GET " + pathGeste, s.scoped(s.gesteDetail)},
		{"GET " + pathKind, s.scoped(s.gesteKind)},
		{"GET /pre", s.pre},
		{"GET /scene", s.scene},
		{"GET /palette", s.palette},
		{"GET /alertes", s.alertes},
		{"GET /findings", s.scoped(s.findings)},
		{"GET /status", s.status},
		{"POST /scan", s.requestScan},
		{"GET /update", s.updateStatus},
		{"GET /bumps", s.bumpsPage},
		{"GET /", s.notFound}, // toute autre adresse : une page, pas « 404 page not found »
		{"POST /bumps/check", s.requestBumpCheck},
		{"POST /bumps/ignore", s.ignoreBump},
		{"POST /actions/open-pr", s.openPR},
		{"GET /actions/open-pr/status", s.openPRStatus},
		{"GET " + pathRedeploy, s.redeployFragment},
		{"POST " + pathRedeploy, s.redeploy},
		{"POST /actions/recheck", s.recheck},
		{"GET /actions/recheck/status", s.recheckStatus},
		{"GET /intrusions", s.intrusionsPage},
		{"GET /intrusions/etat", s.intrusionStamp},
		{"POST /intrusions/check", s.requestIntrusionCheck},
		{"POST /intrusions/validate", s.validateIntrusion},
		{"POST /intrusions/triage", s.triageIntrusion},
		{"POST /update", s.selfUpdate},
		{"POST /update/check", s.requestUpdateCheck},
		{"POST /restart", s.selfRestart},
		{"POST /nodes/token", s.createToken},
		{"GET /nodes", s.nodesFragment},
		{"POST /nodes/{name}/task/{kind}", s.requestNodeTask},
		{"POST /nodes/{name}/remove", s.removeNode},
		{"GET /devices", s.devicesFragment},
		{"POST /devices/pair", s.pairDevice},
		{"POST /devices/pair/close", s.closePair},
		{"POST /devices/{id}/{action}", s.deviceAction},
		{"GET /targets/{id}", s.target},
		{"POST /targets/{id}/criticality", s.setCriticality},
		{"POST /targets/{id}/origin", s.setOrigin},
		{"POST /targets/{id}/topology", s.setTopology},
		{"POST /targets/{id}/exposure", s.setExposure},
		{"POST /triage", s.setTriage},
		{"POST /correctifs/decision", s.setActionDecision},
		{"GET /triage/form", s.triageForm},
		{"GET /vulns/{id}", s.vuln},
	}...)
}

// settingsRoutes : l'onglet Paramètres et la première installation.
func (s *Server) settingsRoutes() []route {
	return []route{
		{"GET /parametres", s.settingsPage},
		{"GET /parametres/panel", s.settingsPanelGet},
		{"POST /parametres", s.saveSettings},
		{"POST /parametres/destinations/{action}", s.webhookAction},
		{"POST /parametres/liste/{action}", s.listAction},
		{"POST /parametres/connecteur/test", s.connectorTest},
		{"POST /bienvenue/{action}", s.onboardingAction},
		{"GET /parametres/sauvegarde", s.exportSettings},
		{"POST /parametres/sauvegarde", s.importSettings},
	}
}

// selfUpdate dépose la demande de mise à jour, sauf quand le déploiement s'en charge.
func (s *Server) selfUpdate(w http.ResponseWriter, r *http.Request) {
	if s.NoSelfUpdate {
		http.Error(w, "mise à jour gérée par le déploiement (Flux, Helm…)", http.StatusNotFound)
		return
	}
	s.requestUpdate(w, r)
}

// selfRestart dépose la demande de redémarrage, sauf quand le déploiement s'en charge.
func (s *Server) selfRestart(w http.ResponseWriter, r *http.Request) {
	if s.NoSelfUpdate {
		http.Error(w, "redémarrage géré par le déploiement (Flux, Helm…)", http.StatusNotFound)
		return
	}
	s.requestRestart(w, r)
}

// secure ajoute les en-têtes de sécurité, refuse les envois venus d'un autre site et
// vérifie la connexion (auth.go).
func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		if !sameSite(r) {
			http.Error(w, "requête refusée", http.StatusForbidden)
			return
		}
		if r = s.authenticate(w, r); r != nil {
			if !publicPath(r.URL.Path) {
				// Rien de ce qui demande une connexion ne reste dans le cache du navigateur :
				// après la déconnexion, « Retour » ne doit pas réafficher la page.
				h.Set("Cache-Control", "no-store")
			}
			next.ServeHTTP(w, r)
		}
	})
}

func cacheStatic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		next.ServeHTTP(w, r)
	})
}

// render rend un gabarit dans un tampon, puis l'envoie : une erreur de gabarit (méthode non
// inscrite, donnée inattendue) donne une erreur 500, jamais une page tronquée servie en 200.
func (s *Server) render(w http.ResponseWriter, page, name string, data any) {
	var buf bytes.Buffer
	if err := s.pages[page].ExecuteTemplate(&buf, name, data); err != nil {
		slog.Error("rendu", "page", page, "gabarit", name, "erreur", err)
		http.Error(w, "erreur interne : la page n'a pas pu être rendue", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "introuvable", http.StatusNotFound)
		return
	}
	if errors.Is(err, store.ErrSnapshotPending) {
		s.pending(w)
		return
	}
	slog.Error("requête", "erreur", err)
	http.Error(w, "erreur interne", http.StatusInternalServerError)
}

// pending : le premier calcul des constats n'est pas fini. Une page honnête, rechargée
// par le navigateur (en-tête Refresh : la CSP interdit le script en ligne), plutôt qu'une
// requête qui attend.
func (s *Server) pending(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Retry-After", "3")
	h.Set("Refresh", "3")
	w.WriteHeader(http.StatusServiceUnavailable)
	if err := s.pages[pageAttente].ExecuteTemplate(w, "layout", waitData{Tab: pageAttente, Version: s.Version}); err != nil {
		slog.Error("rendu", "page", pageAttente, "erreur", err)
	}
}

// waitData : la page d'attente (calcul des constats, ou ouverture de la base : opening.go).
type waitData struct {
	Tab     string
	Version string
	Opening bool   // la base n'est pas encore ouverte
	Cause   string // pourquoi le dernier essai d'ouverture a échoué
	Retry   string // quand le prochain essai aura lieu
}

// ---- Statut des analyses ----

type statusData struct {
	Last    *store.Scan
	Pending bool
	Running bool
	Run     *runView // analyse en cours
	// Sources : pendant la première analyse (aucune n'a encore abouti), ce que chaque source a
	// déjà donné, au fil de l'eau.
	Sources []store.ScanSource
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
	{"coolify", "Coolify"},
	{store.KindHost, "Hôte"},
	{"images", "Images"},
	{phaseOSV, "Correspondance OSV"},
	{"vulns", "Téléchargement des fiches"},
	{"link", "Analyse des résultats"},
	{"intel", "KEV / EPSS"},
}

// stepState : l'étape i est faite, en cours ou à venir quand l'analyse en est à cur.
func stepState(i, cur int) string {
	switch {
	case cur >= 0 && i < cur:
		return "done"
	case i == cur:
		return "active"
	}
	return "todo"
}

// phaseLabel dit où en est la phase en cours.
func phaseLabel(sc store.Scan, step string) string {
	switch sc.Phase {
	case "images":
		return fmt.Sprintf("Analyse des images : %d sur %d", sc.Done+1, sc.Total)
	case phaseOSV:
		return fmt.Sprintf("Interrogation d'OSV pour %d paquets", sc.Total)
	case "vulns":
		if sc.Total == 0 {
			return "Aucune fiche à télécharger : toutes sont à jour"
		}
		return fmt.Sprintf("Fiches téléchargées : %d sur %d (seules les fiches nouvelles ou modifiées)", sc.Done, sc.Total)
	case "link":
		return fmt.Sprintf("Rattachement aux paquets : %d sur %d", sc.Done, sc.Total)
	}
	return step + "…"
}

// newRunView : l'état affiché de l'analyse sc. coolify : Coolify est relié (sinon son étape
// n'est pas montrée).
func newRunView(sc store.Scan, now time.Time, coolify bool) *runView {
	defs := fullSteps
	switch {
	case sc.Kind == "match":
		defs = fullSteps[3:]
	case !coolify && sc.Phase != fullSteps[0].phase:
		defs = fullSteps[1:]
	}
	cur := -1
	for i, d := range defs {
		if d.phase == sc.Phase {
			cur = i
		}
	}
	v := &runView{Percent: -1, Elapsed: now.Sub(sc.StartedAt).Round(time.Second), Detail: sc.Detail}
	for i, d := range defs {
		v.Steps = append(v.Steps, stepView{d.label, stepState(i, cur)})
	}
	v.Label = "Démarrage…"
	if cur >= 0 {
		v.Label = phaseLabel(sc, defs[cur].label)
	}
	if sc.Total > 0 && sc.Phase != phaseOSV {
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
	scans, err := s.Store.Scans(r.Context(), store.ScopeOf(r.Context()), 5)
	if err != nil {
		return d, err
	}
	var running *store.Scan
	for i := range scans {
		if scans[i].Status == "running" {
			running = cmp.Or(running, &scans[i])
			continue
		}
		if d.Last == nil {
			d.Last = &scans[i]
		}
	}
	if running != nil {
		coolify, err := s.Store.CoolifyRead(r.Context())
		if err != nil {
			return d, err
		}
		d.Run, d.Running = newRunView(*running, time.Now(), coolify), true
	}
	if d.Pending, err = s.Store.PendingScanRequest(r.Context()); err != nil {
		return d, err
	}
	if d.Running && (d.Last == nil || d.Last.Status != "ok") {
		d.Sources, err = s.Store.ScanSources(r.Context(), store.ScopeOf(r.Context()))
	}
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
	Helm    string // principal dans un pod : le chart en secondaire dans un autre cluster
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
	d := tokenData{
		Token: tok, Install: "curl -fsSL " + InstallScript + " | sudo sh",
		Command: JoinCommand(s.Join.URL, tok), Expires: exp, Join: s.Join,
	}
	if s.Join.Kube {
		d.Helm = HelmJoinCommand(s.Join.URL, tok)
	}
	s.render(w, "partials", "token", d)
}

// ---- Pages ----

type targetGroup struct {
	Title    string
	Kind     string // machines, project, other, platform
	Targets  []store.TargetSummary
	Relevant store.Counts // failles pertinentes du groupe (somme des cibles)
	Noise    int
	Nodes    []string // machines où le projet tourne
}

// groupTargets range les cibles pour la page Projets : les machines (hôtes, VM et
// conteneurs système Incus), puis un groupe par projet — Coolify, docker compose,
// application Kubernetes — quelle que soit la machine, puis le reste et la plateforme.
func groupTargets(ts []store.TargetSummary) []targetGroup {
	machines := targetGroup{Title: labelMachines, Kind: kindMachines}
	other := targetGroup{Title: labelOther, Kind: kindOther}
	platform := targetGroup{Title: labelPlatform, Kind: kindPlatform}
	projects := map[string]*targetGroup{}
	var names []string
	for _, t := range ts {
		var g *targetGroup
		switch title, kind := groupOf(&t); kind {
		case kindMachines:
			g = &machines
		case kindPlatform:
			g = &platform
		case kindProject:
			g = projects[title]
			if g == nil {
				g = &targetGroup{Title: title, Kind: kind}
				projects[title] = g
				names = append(names, title)
			}
		default:
			g = &other
		}
		g.add(t)
	}
	slices.SortFunc(names, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	ordered := make([]*targetGroup, 0, 1+len(names)+2)
	ordered = append(ordered, &machines)
	for _, n := range names {
		ordered = append(ordered, projects[n])
	}
	ordered = append(ordered, &other, &platform)
	out := []targetGroup{}
	for _, g := range ordered {
		if len(g.Targets) > 0 {
			out = append(out, *g)
		}
	}
	return out
}

// Sortes de groupes de Projets, et titres des groupes fixes.
const (
	kindMachines  = "machines"
	kindProject   = "project"
	kindOther     = "other"
	kindPlatform  = "platform"
	labelOther    = "Autres conteneurs"
	labelPlatform = "Plateforme"
)

// groupOf : le groupe d'une cible sur la page Projets, son titre et sa sorte (voir groupTargets).
func groupOf(t *store.TargetSummary) (title, kind string) {
	project := t.Project
	if project == "" {
		project = t.CoolifyProject // cible enregistrée avant l'ajout des projets
	}
	if project == "" && t.CoolifyUUID != "" {
		project = "Applications Coolify"
	}
	switch {
	case t.Kind == store.KindHost:
		return labelMachines, kindMachines
	case t.Platform:
		return labelPlatform, kindPlatform
	case project != "":
		return project, kindProject
	}
	return labelOther, kindOther
}

func (g *targetGroup) add(t store.TargetSummary) {
	g.Targets = append(g.Targets, t)
	g.Relevant.Critical += t.Relevant.Critical
	g.Relevant.High += t.Relevant.High
	g.Relevant.Medium += t.Relevant.Medium
	g.Relevant.Low += t.Relevant.Low
	g.Relevant.Unknown += t.Relevant.Unknown
	g.Relevant.Fixable += t.Relevant.Fixable
	g.Noise += t.Noise
	if !slices.Contains(g.Nodes, t.Node) {
		g.Nodes = append(g.Nodes, t.Node)
	}
}

func filterFrom(q url.Values) store.FindingFilter {
	f := store.FindingFilter{
		TargetID:    q.Get("target"),
		Severity:    strings.ToUpper(q.Get(paramSeverity)),
		Query:       q.Get("q"),
		FixableOnly: q.Get(paramFixable) == "1",
		WaitingOnly: q.Get(paramFixable) == "0",
		KEVOnly:     q.Get(paramKEV) == "1",
		Priority:    q.Get("priority"),
		Dismissed:   q.Get("dismissed") == "1",
		Relevance:   relevanceParam(q.Get("relevance")),
		Limit:       pageSize,
	}
	if isNoiseView(f.Relevance) {
		f.Limit = noiseLimit // regroupé par paquet : il faut la liste entière
	} else if o, err := strconv.Atoi(q.Get("offset")); err == nil && o > 0 && o <= 1_000_000 {
		f.Offset = o
	}
	if d, err := strconv.Atoi(q.Get(paramDays)); err == nil && d > 0 && d <= 365 {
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
	case periodAll:
		return ""
	case paramNoise, relevance.Unlikely, relevance.Unused:
		return v
	}
	return relevance.Relevant
}

// Taille d'une page de la liste des failles : au-delà, le bouton « afficher plus »
// charge la suite. Rendre des centaines de lignes coûtait plus que tout le reste de la page.
// Hors de la fiche d'une cible, une page compte des lignes (une faille sur toutes ses
// cibles), pas des constats : voir findingRows.
const (
	pageSize   = 50
	noiseLimit = 300
)

func isNoiseView(r string) bool {
	return r == paramNoise || r == relevance.Unlikely || r == relevance.Unused
}

// findingsPage lit une page de constats et l'adresse de la suivante ("" : c'est la dernière).
func (s *Server) findingsPage(r *http.Request, f store.FindingFilter, q url.Values) ([]store.Finding, string, error) {
	want := f.Limit
	f.Limit++
	found, err := s.Store.Findings(r.Context(), f)
	if err != nil || len(found) <= want || isNoiseView(f.Relevance) {
		return found[:min(len(found), want)], "", err
	}
	next := url.Values{}
	for k, v := range q {
		next[k] = v
	}
	next.Set("offset", strconv.Itoa(f.Offset+want))
	next.Set("rows", "1")
	return found[:want], "/findings?" + next.Encode(), nil
}

type findingsData struct {
	Filter store.FindingFilter
	Rows   rowPage
	List   gridView
	Now    time.Time
}

func (s *Server) findings(w http.ResponseWriter, r *http.Request) {
	key := s.pageKey(r)
	if s.serveCached(w, r, key) {
		return
	}
	q := r.URL.Query()
	f := filterFrom(q)
	rows, err := s.findingRows(r, f, q)
	if err != nil {
		s.fail(w, err)
		return
	}
	now := time.Now()
	d := findingsData{Filter: f, Rows: rows, Now: now}
	path := "/failles"
	if f.TargetID != "" {
		path = "/targets/" + url.PathEscape(f.TargetID)
	}
	d.List = findingView(path, listQuery(r.Context(), q, findingParams), f, &findingFacets{}, rows.Sev, now)
	if q.Get("rows") == "1" {
		s.renderCached(w, r, key, "partials", "findingrows", d)
		return
	}
	s.renderCached(w, r, key, "partials", "findings", d)
}

type targetData struct {
	Tab         string
	Version     string
	Criticality string
	OriginSet   string // origine fixée à la main ("" : détection automatique)
	OriginWhy   string // pourquoi la détection la range chez vous, quand ce n'est pas évident
	Topology    store.Topology
	Target      store.TargetSummary
	Filter      store.FindingFilter
	Rows        rowPage
	List        gridView
	Now         time.Time
	Actions     []store.Action // ce qu'il y a à faire sur cette cible
	// Services : sur une machine, les services installés hors conteneur, d'un regard : List (dans
	// l'ordre du catalogue : Label, Version, Running, Public, LocalOnly, Ports, Behind, Latest,
	// Ended, EndNote, Vendor, Exe, VersionFrom, Vulns, Urgent, Priority) et Summary (Total,
	// Running, Public, Behind, Ended, UnknownVersion, Vulnerable).
	Services store.HostServicesView
}

func (s *Server) target(w http.ResponseWriter, r *http.Request) {
	canonicalURL(w, r, findingParams, findingSchema(nil, time.Now()).Parse)
	key := s.pageKey(r)
	if s.serveCached(w, r, key) {
		return
	}
	t, err := s.Store.TargetSummary(r.Context(), r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		s.missing(w, r, missingTarget)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	q := r.URL.Query()
	q.Set("target", t.ID)
	f := filterFrom(q)
	rows, err := s.findingRows(r, f, q)
	if err != nil {
		s.fail(w, err)
		return
	}
	d := targetData{Tab: pageProjets, Version: s.Version, OriginWhy: t.OriginWhy(), Target: t, Filter: f, Rows: rows, Now: time.Now()}
	if err := s.targetContext(r.Context(), &d); err != nil {
		s.fail(w, err)
		return
	}
	facets, err := s.facetsOf(r.Context(), t.ID, d.Now)
	if err != nil {
		s.fail(w, err)
		return
	}
	d.List = findingView("/targets/"+url.PathEscape(t.ID), listQuery(r.Context(), q, findingParams), f, facets, rows.Sev, d.Now)
	s.renderCached(w, r, key, "target", "layout", d)
}

// targetContext : ce que la fiche montre autour de la liste des constats.
func (s *Server) targetContext(ctx context.Context, d *targetData) (err error) {
	id := d.Target.ID
	if d.Criticality, err = s.Store.Criticality(ctx, id); err != nil {
		return err
	}
	if d.OriginSet, err = s.Store.OriginOverride(ctx, id); err != nil {
		return err
	}
	if d.Topology, err = s.Store.TopologyOf(ctx, id); err != nil {
		return err
	}
	plan, err := s.Store.Actions(ctx, "", id)
	if err != nil {
		return err
	}
	d.Actions = plan.Actions
	d.Services, err = s.Store.HostServicesView(ctx, id)
	return err
}

type vulnData struct {
	Tab      string
	Version  string
	Impact   impact.Tag
	Affected []affectedPkg
	Vuln     store.Vuln
	Filter   store.FindingFilter
	Rows     rowPage
	List     gridView // vide : la fiche liste ses constats sans barre
	Now      time.Time

	Stage     string   // l'étape du constat le moins avancé : c'est lui qui reste à faire
	Fixed     string   // version qui corrige, si tous les paquets touchés en ont une
	FixedPkgs int      // paquets touchés qui ont une version corrigée
	Pkgs      int      // paquets touchés (nom et version)
	KEV       bool     // exploitée en vrai (catalogue KEV)
	Inherited string   // CVE en alias, exploitée dans un autre logiciel (store.FindingVuln.Inherited)
	Refs      []string // avis groupés de la distribution qui citent la faille
	Members   []string // avis groupé : les failles suivies qui le citent, une à une
	Targets   int      // cibles touchées
	Verdict   vulnVerdict
	Gone      *vulnGone // la fiche est purgée : ce que l'historique en sait (vulngone.go)
}

func (s *Server) vuln(w http.ResponseWriter, r *http.Request) {
	key := s.pageKey(r)
	if s.serveCached(w, r, key) {
		return
	}
	v, err := s.Store.GetVuln(r.Context(), store.ScopeOf(r.Context()), r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		// Un numéro CVE mène à la fiche qui le porte (GHSA, avis de distribution…).
		if id, aerr := s.Store.VulnIDForCVE(r.Context(), store.ScopeOf(r.Context()), strings.ToUpper(r.PathValue("id"))); aerr == nil {
			http.Redirect(w, r, "/vulns/"+url.PathEscape(id), http.StatusFound)
			return
		}
		s.vulnGone(w, r, key)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	f := store.FindingFilter{VulnID: v.ID, Limit: 1000}
	found, err := s.Store.Findings(r.Context(), f)
	if err != nil {
		s.fail(w, err)
		return
	}
	aff := affectedOf(v.Raw)
	d := vulnData{
		Tab: pageFailles, Version: s.Version, Vuln: v, Filter: f, Rows: rowPage{Groups: findingGroups(found, time.Now())}, Now: time.Now(),
		Impact: impact.Classify(v.ID, v.Summary, v.Details), Affected: aff,
		Stage: store.StageLabel(lifeStages[currentStage(found)]),
	}
	d.Fixed, d.FixedPkgs, d.Pkgs = fixedOf(found)
	seen := map[string]bool{}
	for _, x := range found {
		seen[x.TargetID] = true
		d.KEV = d.KEV || x.KEV
		if len(d.Refs) == 0 {
			d.Refs = x.Refs
		}
		d.Inherited = cmp.Or(d.Inherited, x.Inherited)
	}
	d.Targets = len(seen)
	if d.Members, err = s.Store.AdvisoryCVEs(r.Context(), v.ID); err != nil {
		s.fail(w, err)
		return
	}
	if d.Verdict, err = s.vulnVerdictOf(r.Context(), v.ID, found); err != nil {
		s.fail(w, err)
		return
	}
	s.renderCached(w, r, key, "vuln", "layout", d)
}

// ---- Fonctions des gabarits ----

var funcs = template.FuncMap{
	"cell":             cellOf,
	"familyRow":        familyRow,
	"gauge":            gaugeScene,
	"urgentCount":      urgentCount,
	"plural":           plural,
	"originLabel":      store.OriginLabel,
	"exposureLabel":    store.ExposureLabel,
	"roles":            func() []string { return store.Roles },
	"outages":          func() []string { return store.Outages },
	"roleLabel":        store.RoleLabel,
	"exportURL":        exportURL,
	"scopedURL":        scopedURL,
	"folderOf":         folderOf,
	"folderLabel":      folderLabel,
	"hookFolderOK":     hookFolderOK,
	"outageLabel":      store.OutageLabel,
	"stageLabel":       store.StageLabel,
	"labelCriticality": store.LabelCriticality,
	"criticalities":    func() []string { return []string{store.CriticalityHigh, store.CriticalityNormal, store.CriticalityLow} },
	"statusLabel":      store.StatusLabel,
	"causeLabel":       store.CauseLabel,
	"knownFrom":        knownFrom,
	"statuses":         func() []string { return store.Statuses },
	"relevanceLabel":   relevance.Label,
	"basisLabel": func(b string) string {
		if b == relevance.Detected {
			return "constaté"
		}
		return "supposé"
	},
	"isNoiseView": isNoiseView,
	"queryEsc":    url.QueryEscape,
	"anchor":      anchor,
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
	"feedNames":  func() []string { return []string{paramKEV, feedEPSS} },
	"upper":      strings.ToUpper,
	"priorities": func() []string { return []string{store.PriorityUrgent, store.PriorityHigh, store.PriorityMedium} },
	"percent": func(f float64) string {
		if f < 0.1 {
			return frNum(f*100, 1) + "\u202f%"
		}
		return frNum(f*100, 0) + "\u202f%"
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
	"ago": ago,
	"agoRFC": func(s string) string {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return s
		}
		return ago(t)
	},
	"dur":          dur,
	"days":         days,
	"elapsed":      elapsed,
	"changed":      changed,
	"actionRows":   actionRows,
	"dayLabel":     dayLabel,
	"count":        count,
	"today":        func() string { return time.Now().Format(time.DateOnly) },
	"periods":      func() []historyPeriod { return historyPeriods },
	"since":        scanDuration,
	"isNew":        isNew,
	"silent":       func(n store.Node, now time.Time) bool { return n.Silent(now) },
	"silenceHint":  func(n store.Node, now time.Time) string { return n.SilenceHint(now) },
	"controllable": func(n store.Node, now time.Time) bool { return n.Controllable(now) },
	"taskKinds":    func() []string { return store.TaskKinds },
	"anyTask": func(ns []store.Node) bool {
		for _, n := range ns {
			if n.Task != nil && n.Task.Active() {
				return true
			}
		}
		return false
	},
	"taskLabel": func(kind string) string {
		switch kind {
		case store.TaskScan:
			return "Scanner"
		case store.TaskRestart:
			return "Redémarrer"
		case store.TaskUpdate:
			return "Mettre à jour"
		}
		return kind
	},
	"taskState": func(t store.NodeTask) string {
		what := map[string]string{store.TaskScan: "Inventaire", store.TaskRestart: "Redémarrage", store.TaskUpdate: "Mise à jour"}[t.Kind]
		switch t.Status {
		case store.TaskPending:
			return what + " demandé, en attente du secondaire (moins d'une minute)"
		case store.TaskRunning:
			return what + " en cours"
		case store.TaskOK:
			return what + " : " + t.Message
		case store.TaskExpired:
			return what + " abandonné : " + t.Message
		}
		return what + " en échec : " + t.Message
	},
	"hasPrefix": strings.HasPrefix,
	// pod : le déploiement d'un pod Kubernetes (cluster, espace de noms, charge de travail),
	// nil pour toute autre cible ; à lire avec {{with pod .Deploy}}.
	"pod": func(d *report.Deploy) *report.Deploy {
		if d == nil || d.Runtime != report.RuntimeKube {
			return nil
		}
		return d
	},
	// nodeOf : le cluster dont une machine (cible hôte) est un nœud, "" sinon.
	"nodeOf":      store.NodeCluster,
	"join":        strings.Join,
	"pathEsc":     url.PathEscape,
	"redeployURL": redeployURL,
	"fleetWideOf": fleetWideOf,
	"date":        func(t time.Time) string { return t.Local().Format("02/01/2006 15:04") },
	"score":       func(f float64) string { return frNum(f, 1) },
	"shortDay":    shortDay,
	"progScene":   func(p int) string { return js(map[string]any{"kind": "progress", "pct": p}) },
	"iconNames": func() []string {
		return []string{"overview", pageFailles, pageCorrectifs, pageProjets, pageHistorique, pageVeille, "versions", pageIntrusions, pageSettings, "search", pagePre, "scan", "alerts"}
	},
	"pctOf": func(a, b int) int {
		if b <= 0 {
			return 0
		}
		return a * 100 / b
	},
	"severities": func() []string { return osv.Severities },
	"safeURL": func(u string) template.URL { //nolint:forbidigo // type rendu ; la conversion est justifiée dessous
		if strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://") {
			return template.URL(u) //nolint:forbidigo // schéma http(s) vérifié juste au-dessus
		}
		return "#"
	},
	"short": func(s string, n int) string {
		if r := []rune(s); len(r) > n {
			return string(r[:n]) + "…"
		}
		return s
	},
	store.KindHost: func(u string) string {
		if p, err := url.Parse(u); err == nil && p.Host != "" {
			return p.Host
		}
		return u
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

// anchor fait d'un titre un identifiant d'ancre (voir store.Anchor).
func anchor(s string) string { return store.Anchor(s) }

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

// Littéraux du paquet, nommés une fois.
const (
	pageProjets    = "projets"    // onglet et gabarit Projets
	pageFailles    = "failles"    // onglet et gabarit Failles
	pageSettings   = "settings"   // onglet et gabarit Réglages
	pageVeille     = "veille"     // onglet et gabarit Veille
	pageIntrusions = "intrusions" // onglet et gabarit Intrusions
	pageHistorique = "historique" // onglet et gabarit Historique
	pageCorrectifs = "correctifs" // onglet et gabarit Correctifs
	periodAll      = "all"        // période « tout l'historique »
	stateError     = "error"      // état d'une demande en échec
	phaseOSV       = "osv"        // phase de correspondance OSV d'une analyse
)

// Littéraux du paquet, nommés une fois.
const (
	pagePre     = "pre"      // gabarit du pré (vue d'ensemble illustrée)
	pageAttente = "attente"  // gabarit « calcul en cours » (ErrSnapshotPending)
	pathHealthz = "/healthz" // sonde de vie, sans base ni session
	paramPeriod = "period"   // paramètre d'URL de la période de l'historique
)

// plural : one pour 0 ou 1, many au-delà.
func plural(n int, one, many string) string {
	if n > 1 {
		return many
	}
	return one
}
