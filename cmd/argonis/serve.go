package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/link"
	"github.com/LightInn/argonis/internal/mcpserver"
	"github.com/LightInn/argonis/internal/netlimit"
	"github.com/LightInn/argonis/internal/remote"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/web"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// logAddr : attribut de journal de l'adresse d'écoute.
const logAddr = "adresse"

// listener : un serveur HTTP à lancer, avec son message de démarrage.
type listener struct {
	srv   *http.Server
	tls   bool // certificat déjà dans srv.TLSConfig
	msg   string
	attrs []any
}

// serve écoute, au plus netlimit.PerAddr connexions par adresse distante (hors proxys de
// confiance).
func (l listener) serve(ctx context.Context, trusted []netip.Prefix) error {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", l.srv.Addr)
	if err != nil {
		return err
	}
	slog.Info(l.msg, l.attrs...)
	ln = netlimit.Listen(ln, netlimit.PerAddr, trusted)
	if l.tls {
		return l.srv.ServeTLS(ln, "", "")
	}
	return l.srv.Serve(ln)
}

func runServe(ctx context.Context) (err error) {
	tuneRuntime(512<<20, 2)
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	// Le dashboard écoute avant d'ouvrir la base : le collecteur peut la tenir (mise à niveau),
	// et un port fermé se lit « injoignable » dans le navigateur. En attendant, /healthz
	// répond et toute page est une page d'attente (web.Opening).
	opening, err := web.NewOpening(version)
	if err != nil {
		return err
	}
	g := &gate{}
	g.set(opening)
	run := &servers{ctx: ctx, trusted: cfg.TrustedProxies, errc: make(chan error, 4)}
	run.start(listener{
		srv: &http.Server{
			Addr:              cfg.Listen,
			Handler:           g,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
		},
		msg:   "dashboard démarré",
		attrs: []any{logAddr, "http://" + cfg.Listen, "version", version},
	})
	st, err := openWhileServing(ctx, cfg.DBPath, opening, run.errc)
	if errors.Is(err, context.Canceled) {
		return run.stop(ctx, nil) // arrêt demandé pendant l'ouverture
	}
	if err != nil {
		return run.stop(ctx, err)
	}
	defer func() { err = errors.Join(err, st.Close()) }()
	slog.Info("base ouverte", "base", cfg.DBPath)
	srv, links, err := dashboardFor(ctx, cfg, st)
	if err != nil {
		return run.stop(ctx, err)
	}
	g.set(srv.Handler())
	for _, l := range links {
		run.start(l)
	}
	return run.wait(ctx)
}

// dashboardFor prépare le dashboard et les écoutes qui ont besoin de la base (API des
// appareils, réception des secondaires), une fois celle-ci ouverte.
func dashboardFor(ctx context.Context, cfg config.Config, st *store.Store) (*web.Server, []listener, error) {
	warmReadCache(ctx, st)
	srv, err := web.New(st, cfg.Password, version)
	if err != nil {
		return nil, nil, err
	}
	// Sur une adresse réseau sans mot de passe, le dashboard est fermé à qui n'a pas de
	// session : seule la page de connexion répond, et la première passkey s'enregistre avec
	// un code émis sur le serveur (argonis passkey add).
	srv.Locked = cfg.Password == "" && !isLoopback(cfg.Listen)
	if srv.Locked {
		if has, err := st.HasPasskeys(ctx); err == nil && !has {
			slog.Warn("dashboard fermé : ni mot de passe ni passkey ; enregistrez une passkey avec le code de « sudo argonis passkey add »", logAddr, cfg.Listen)
		}
	}
	srv.PasswordFallback = cfg.PasswordFallback
	srv.TrustedProxies = cfg.TrustedProxies
	srv.Listen = cfg.Listen
	// Pour « argonis passkey add », qui peut être lancée sans l'environnement du service : le
	// tunnel SSH qu'elle propose doit viser le port où le dashboard écoute vraiment.
	if err := st.SetMeta(ctx, store.MetaWebListen, cfg.Listen); err != nil {
		slog.Debug("adresse d'écoute non publiée", "erreur", err)
	}
	srv.Fallback = cfg
	srv.NoSelfUpdate = !cfg.SelfUpdate
	srv.Join.Kube = cfg.Kubernetes // dans un pod, la réception s'ouvre par le chart
	srv.Place = cfg.Place
	links, err := linkListeners(cfg, st, srv)
	return srv, links, err
}

// gate : le gestionnaire du dashboard, remplacé quand la base est ouverte.
type gate struct{ h atomic.Pointer[http.Handler] }

func (g *gate) set(h http.Handler) { g.h.Store(&h) }

func (g *gate) ServeHTTP(w http.ResponseWriter, r *http.Request) { (*g.h.Load()).ServeHTTP(w, r) }

// openRetryMax : le plus long délai entre deux essais d'ouverture de la base.
var openRetryFirst, openRetryMax = time.Second, 30 * time.Second

// openWhileServing ouvre la base, en réessayant sans fin : un échec (base tenue au-delà du
// délai d'attente, droits, dossier absent) est affiché par la page d'attente et journalisé,
// et le processus reste en marche au lieu de boucler en redémarrages. S'arrête sur l'arrêt
// demandé (erreur du contexte) ou la panne d'une écoute.
func openWhileServing(ctx context.Context, path string, opening *web.Opening, errc <-chan error) (*store.Store, error) {
	type opened struct {
		st  *store.Store
		err error
	}
	delay := openRetryFirst
	for {
		res := make(chan opened, 1)
		go func() {
			st, err := store.Open(ctx, path)
			res <- opened{st, err}
		}()
		var err error
		select {
		case o := <-res:
			if o.err == nil {
				return o.st, nil
			}
			err = o.err
		case <-ctx.Done():
			return nil, ctx.Err()
		case err := <-errc:
			return nil, err
		}
		slog.Warn("ouverture de la base", "erreur", err, "nouvel essai dans", delay)
		cause, waiting := openCause(err)
		opening.Failed(cause, waiting, time.Now().Add(delay))
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		case err := <-errc:
			return nil, err
		}
		delay = min(2*delay, openRetryMax)
	}
}

// openCause : la cause d'un échec d'ouverture, dite sans chemin ni détail interne (la page
// d'attente est publique ; le journal a l'erreur complète). waiting : la base est seulement
// tenue par une autre écriture, l'ouverture aboutira quand elle se termine.
func openCause(err error) (cause string, waiting bool) {
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "locked") || strings.Contains(msg, "busy"):
		return "la base est tenue par une autre écriture (mise à niveau du collecteur ?)", true
	case os.IsPermission(err) || strings.Contains(msg, "permission denied") || strings.Contains(msg, "readonly"):
		return "accès à la base refusé (droits du fichier ou du dossier)", false
	case os.IsNotExist(err) || strings.Contains(msg, "no such file") || strings.Contains(msg, "unable to open"):
		return "base introuvable ou impossible à créer (dossier absent ?)", false
	}
	return "erreur à l'ouverture de la base (journalctl -u argonis-web)", false
}

// servers : les écoutes en cours ; la panne de l'une les arrête toutes.
type servers struct {
	ctx     context.Context //nolint:containedctx // le contexte du processus, pour les écoutes lancées en cours de route
	trusted []netip.Prefix  // proxys de confiance (netlimit)
	ls      []listener
	errc    chan error
}

func (s *servers) start(l listener) {
	s.ls = append(s.ls, l)
	go func() { s.errc <- l.serve(s.ctx, s.trusted) }()
}

// wait sert jusqu'à l'arrêt demandé ou la panne d'une écoute.
func (s *servers) wait(ctx context.Context) error {
	var err error
	select {
	case <-ctx.Done():
	case err = <-s.errc:
	}
	return s.stop(ctx, err)
}

// stop arrête toutes les écoutes (5 s au plus) ; err est la cause de l'arrêt (nil : demandé).
func (s *servers) stop(ctx context.Context, err error) error {
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	for _, l := range s.ls {
		_ = l.srv.Shutdown(sctx)
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// warmReadCache : le dashboard ne fait que lire presque tout le temps. L'instantané des
// constats est gardé tant que les données ne changent pas (5 min au plus), et calculé dès
// le démarrage pour que la première page n'attende pas.
func warmReadCache(ctx context.Context, st *store.Store) {
	st.EnableReadCache(5*time.Minute, 4)
	st.ReleaseAfterBuild(debug.FreeOSMemory)
	go func() {
		if err := st.Warm(ctx); err != nil {
			slog.Warn("calcul initial des constats", "erreur", err)
		}
	}()
}

// linkListeners prépare, s'ils sont activés, l'API des appareils et la réception des
// secondaires (TLS au certificat épinglé), et dit au dashboard comment les joindre.
func linkListeners(cfg config.Config, st *store.Store, srv *web.Server) ([]listener, error) {
	if cfg.IngestListen == "" && cfg.APIListen == "" {
		return nil, nil
	}
	cert, pin, err := link.LoadOrCreateCert(cfg.TLSDir)
	if err != nil {
		return nil, fmt.Errorf("certificat TLS: %w", err)
	}
	var out []listener
	if cfg.APIListen != "" {
		srv.API = web.APIInfo{Enabled: true, Pin: pin, URL: apiURL(cfg), Instance: cfg.NodeName}
		out = append(out, listener{
			srv: &http.Server{
				Addr:              cfg.APIListen,
				Handler:           (&remote.Server{Store: st, Instance: cfg.NodeName, Version: version, Fallback: cfg}).Handler(),
				TLSConfig:         link.ServerTLS(cert),
				ReadHeaderTimeout: 10 * time.Second,
				ReadTimeout:       30 * time.Second,
				WriteTimeout:      60 * time.Second,
				IdleTimeout:       2 * time.Minute,
			},
			tls: true, msg: "API des appareils", attrs: []any{logAddr, cfg.APIListen, "empreinte", pin},
		})
	}
	if cfg.IngestListen != "" {
		srv.Join = web.JoinInfo{Enabled: true, Pin: pin, URL: publicURL(cfg), Kube: cfg.Kubernetes}
		out = append(out, listener{
			srv: &http.Server{
				Addr:              cfg.IngestListen,
				Handler:           (&link.Server{Store: st, Version: version, Trusted: cfg.TrustedProxies}).Handler(),
				TLSConfig:         link.ServerTLS(cert),
				ReadHeaderTimeout: 10 * time.Second,
				ReadTimeout:       5 * time.Minute,
				WriteTimeout:      5 * time.Minute,
				IdleTimeout:       2 * time.Minute,
			},
			tls: true, msg: "réception des secondaires", attrs: []any{logAddr, cfg.IngestListen, "empreinte", pin},
		})
	}
	return out, nil
}

func apiURL(cfg config.Config) string {
	if cfg.APIURL != "" {
		return cfg.APIURL
	}
	_, port, err := net.SplitHostPort(cfg.APIListen)
	if err != nil {
		port = "8486"
	}
	if u, err := url.Parse(cfg.PublicURL); err == nil && u.Hostname() != "" {
		return "https://" + net.JoinHostPort(u.Hostname(), port)
	}
	return "https://ADRESSE-DU-PRINCIPAL:" + port
}

func publicURL(cfg config.Config) string {
	if cfg.PublicURL != "" {
		return cfg.PublicURL
	}
	_, port, err := net.SplitHostPort(cfg.IngestListen)
	if err != nil {
		port = "8485"
	}
	return "https://ADRESSE-DU-PRINCIPAL:" + port
}

// runMCP sert le protocole MCP sur l'entrée et la sortie standard, base ouverte en lecture seule.
func runMCP(ctx context.Context) (err error) {
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	st, err := store.OpenReadOnly(ctx, cfg.DBPath)
	if err != nil {
		return fmt.Errorf("%w (lancez argonis mcp sur le principal, en root ou avec sudo -u argonis)", err)
	}
	defer func() { err = errors.Join(err, st.Close()) }()
	st.EnableReadCache(5*time.Minute, 2) // une session MCP enchaîne les questions
	return mcpserver.New(st, cfg.NodeName, version).Run(ctx, &mcp.StdioTransport{})
}
