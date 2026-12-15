// Commande argonis : surveillance des failles d'une machine et de ses conteneurs.
//
//	argonis collect   collecteur (root, sans port ouvert) : inventaire et correspondance OSV en boucle
//	argonis serve     dashboard web (utilisateur sans privilèges)
//	argonis scan      une analyse complète, puis résumé dans le terminal
//	argonis version
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/LightInn/argonis/internal/collector"
	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/coolify"
	"github.com/LightInn/argonis/internal/docker"
	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/web"
)

// version est fixée à la compilation : -ldflags "-X main.version=…".
var version = "dev"

const usage = `argonis %s

Usage :
  argonis collect   lance le collecteur (root) : inventaire et correspondance OSV en boucle
  argonis serve     lance le dashboard web (utilisateur sans privilèges)
  argonis scan      exécute une analyse complète et affiche un résumé
  argonis version   affiche la version

La configuration se fait par variables d'environnement (voir README).
`

func main() {
	level := slog.LevelInfo
	if os.Getenv("ARGONIS_DEBUG") != "" {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))

	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, version)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "collect":
		err = runCollect(ctx)
	case "serve":
		err = runServe(ctx)
	case "scan":
		err = runScan(ctx)
	case "version", "--version", "-v":
		fmt.Println(version)
	case "help", "--help", "-h":
		fmt.Printf(usage, version)
	default:
		fmt.Fprintf(os.Stderr, usage, version)
		os.Exit(2)
	}
	if err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}
}

func newCollector(cfg config.Config, st *store.Store) (*collector.Collector, func(), error) {
	c := &collector.Collector{
		Store:    st,
		OSV:      osv.NewClient(cfg.OSVURL),
		HostRoot: cfg.HostRoot,
		TmpDir:   cfg.TmpDir,
	}
	cleanup := func() {}
	if cfg.Docker {
		d, err := docker.New()
		if err != nil {
			return nil, nil, fmt.Errorf("docker: %w", err)
		}
		c.Docker = d
		cleanup = func() { _ = d.Close() }
	}
	if cfg.CoolifyURL != "" {
		c.Coolify = coolify.NewClient(cfg.CoolifyURL, cfg.CoolifyToken)
	}
	return c, cleanup, nil
}

func runCollect(ctx context.Context) error {
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
	c, cleanup, err := newCollector(cfg, st)
	if err != nil {
		return err
	}
	defer cleanup()
	slog.Info("collecteur démarré", "version", version, "base", cfg.DBPath, "docker", cfg.Docker,
		"coolify", cfg.CoolifyURL != "", "inventaire", cfg.ScanInterval, "correspondance", cfg.MatchInterval)
	return c.Loop(ctx, cfg.ScanInterval, cfg.MatchInterval)
}

func runScan(ctx context.Context) error {
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
	c, cleanup, err := newCollector(cfg, st)
	if err != nil {
		return err
	}
	defer cleanup()
	if err := c.Run(ctx, collector.KindFull); err != nil {
		return err
	}
	ov, err := st.Overview(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("%d cibles, %d paquets\n", len(ov.Targets), ov.Packages)
	fmt.Printf("Failles : %d critiques, %d hautes, %d moyennes, %d basses, %d non notées (%d avec correctif)\n",
		ov.Counts.Critical, ov.Counts.High, ov.Counts.Medium, ov.Counts.Low, ov.Counts.Unknown, ov.Counts.Fixable)
	for _, t := range ov.Targets {
		name := t.Name
		if t.CoolifyName != "" {
			name = t.CoolifyName + " (" + t.Name + ")"
		}
		fmt.Printf("  %-50s %4d paquets  C%d H%d M%d L%d\n", name, t.Packages, t.Counts.Critical, t.Counts.High, t.Counts.Medium, t.Counts.Low)
	}
	return nil
}

func runServe(ctx context.Context) error {
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
	srv, err := web.New(st, cfg.Password, version)
	if err != nil {
		return err
	}
	if cfg.Password == "" && !isLoopback(cfg.Listen) {
		return fmt.Errorf("ARGONIS_LISTEN=%s n'est pas une adresse locale : définissez ARGONIS_PASSWORD", cfg.Listen)
	}
	hs := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	slog.Info("dashboard démarré", "adresse", "http://"+cfg.Listen, "version", version)
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// isLoopback indique si l'adresse d'écoute n'est joignable que depuis la machine.
func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
