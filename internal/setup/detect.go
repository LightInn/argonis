package setup

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/docker"
	"github.com/LightInn/argonis/internal/ingest"
	"github.com/LightInn/argonis/internal/link"
)

// Detected est ce que l'assistant trouve sur la machine avant de poser ses questions.
type Detected struct {
	Hostname   string
	Docker     bool
	Containers int    // conteneurs de Docker, quand il répond
	CoolifyURL string // conteneur coolify trouvé : son adresse locale
	Existing   string // rôle déjà installé : "", Primary ou Secondary
	Addresses  []string
	Current    map[string]string // configuration actuelle (argonis.env + collector.env + web.env)
}

// Detect inspecte la machine (racine root, "/" en production).
func Detect(ctx context.Context, root string) Detected {
	sys := Sys{Root: root}
	d := Detected{Current: map[string]string{}}
	if h, err := os.Hostname(); err == nil {
		d.Hostname = config.SanitizeNodeName(h)
	}
	for _, f := range []string{envFileMain, "collector.env", "web.env", "secondary.env"} {
		for k, v := range ReadEnv(sys.path("/etc/argonis/" + f)) {
			d.Current[k] = v
		}
	}
	switch {
	case exists(sys.path("/etc/systemd/system/argonis-secondary.service")) && exists(sys.path("/etc/argonis/secondary.env")):
		d.Existing = Secondary
	case exists(sys.path("/etc/systemd/system/argonis-collector.service")):
		d.Existing = Primary
	}
	d.Addresses = localAddresses()

	if os.Getenv("DOCKER_HOST") != "" || exists(sys.path("/var/run/docker.sock")) {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if c, err := docker.New(); err == nil {
			defer func() { _ = c.Close() }() // simple détection
			if cs, err := c.Containers(ctx); err == nil {
				d.Docker, d.Containers = true, len(cs)
				d.CoolifyURL = CoolifyURL(cs)
			}
		}
	}
	return d
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// CoolifyURL repère le conteneur principal de Coolify et son port publié.
func CoolifyURL(cs []docker.Container) string {
	for _, c := range cs {
		if c.Name != "coolify" || c.State != "running" {
			continue
		}
		port := "8000"
		for _, p := range c.PublicPorts { // ex. "0.0.0.0:8000->8080/tcp"
			hostSide, ctr, ok := strings.Cut(p, "->")
			if ok && strings.HasPrefix(ctr, "8080/") {
				if _, hp, err := net.SplitHostPort(hostSide); err == nil {
					port = hp
				}
			}
		}
		return "http://127.0.0.1:" + port
	}
	return ""
}

// localAddresses liste les IP de la machine, publiques d'abord, sans celles de Docker.
func localAddresses() []string {
	var public, private []string
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 ||
			strings.HasPrefix(i.Name, "docker") || strings.HasPrefix(i.Name, "br-") || strings.HasPrefix(i.Name, "veth") {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || !n.IP.IsGlobalUnicast() {
				continue
			}
			if n.IP.IsPrivate() {
				private = append(private, n.IP.String())
			} else {
				public = append(public, n.IP.String())
			}
		}
	}
	return append(public, private...)
}

// ValidNodeName vérifie un nom de machine.
func ValidNodeName(s string) bool { return ingest.ValidNodeName(s) }

// TokenURL renvoie l'adresse du principal contenue dans un jeton, ou "".
func TokenURL(token string) string {
	t, err := link.ParseToken(token)
	if err != nil {
		return ""
	}
	return t.URL
}

// CheckCoolify vérifie l'adresse et le jeton d'API Coolify.
func CheckCoolify(ctx context.Context, url, token string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(url, "/")+"/api/v1/version", http.NoBody)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("Coolify injoignable : %w", err)
	}
	res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("jeton refusé par Coolify (HTTP %d)", res.StatusCode)
	}
	return fmt.Errorf("réponse inattendue de Coolify (HTTP %d)", res.StatusCode)
}
