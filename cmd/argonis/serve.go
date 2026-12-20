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
	"runtime/debug"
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
	cfg, st, err := openStore(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, st.Close()) }()
	warmReadCache(ctx, st)
	srv, err := web.New(st, cfg.Password, version)
	if err != nil {
		return err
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
	srv.Fallback = cfg
	srv.NoSelfUpdate = !cfg.SelfUpdate
	links, err := linkListeners(cfg, st, srv)
	if err != nil {
		return err
	}
	dashboard := listener{
		srv: &http.Server{
			Addr:              cfg.Listen,
			Handler:           srv.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
		},
		msg:   "dashboard démarré",
		attrs: []any{logAddr, "http://" + cfg.Listen, "version", version},
	}
	return serveAll(ctx, append([]listener{dashboard}, links...), cfg.TrustedProxies)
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
		srv.Join = web.JoinInfo{Enabled: true, Pin: pin, URL: publicURL(cfg)}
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

// serveAll lance les serveurs jusqu'à l'arrêt demandé ou à la panne de l'un d'eux, puis
// les arrête tous (5 s au plus).
func serveAll(ctx context.Context, ls []listener, trusted []netip.Prefix) error {
	errc := make(chan error, len(ls))
	for _, l := range ls {
		go func() { errc <- l.serve(ctx, trusted) }()
	}
	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	for _, l := range ls {
		_ = l.srv.Shutdown(sctx)
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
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
