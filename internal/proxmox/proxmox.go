// Package proxmox lit les VM et conteneurs LXC d'un nœud Proxmox VE par son API locale, en
// lecture seule, avec un jeton d'API (« utilisateur@royaume!nom=secret », rôle PVEAuditor
// suffisant). Rien n'est exécuté dans les invités.
package proxmox

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Chemins du nœud Proxmox.
const (
	// ConfigDir : le système de fichiers de la grappe (pmxcfs), présent sur tout nœud.
	ConfigDir = "/etc/pve"
	// RootCA : l'autorité qui signe le certificat de l'API de chaque nœud.
	RootCA = "/etc/pve/pve-root-ca.pem"
	// DefaultURL : l'API du nœud local.
	DefaultURL = "https://127.0.0.1:8006"
)

// Types d'invités.
const (
	KindLXC = "lxc"
	KindVM  = "qemu"
)

// Client parle à l'API d'un nœud.
type Client struct {
	base  string
	token string
	node  string
	http  *http.Client
}

// New ouvre un client sur l'API (base vide : DefaultURL), avec le certificat racine de la
// grappe (caPEM). node est le nom du nœud local dans la grappe : seuls ses invités sont lus.
func New(base, token, node string, caPEM []byte) (*Client, error) {
	if token == "" {
		return nil, errors.New("Proxmox : jeton d'API manquant (ARGONIS_PROXMOX_TOKEN ou réglage connectors.proxmox_token)")
	}
	if !strings.Contains(token, "!") || !strings.Contains(token, "=") {
		return nil, errors.New("Proxmox : jeton d'API attendu sous la forme utilisateur@royaume!nom=secret")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("Proxmox : certificat racine de la grappe illisible (" + RootCA + ")")
	}
	if base == "" {
		base = DefaultURL
	}
	return &Client{
		base: strings.TrimRight(base, "/"), token: token, node: node,
		http: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		}},
	}, nil
}

// Open lit le certificat racine sous root et ouvre le client du nœud local.
func Open(root, base, token, node string) (*Client, error) {
	ca, err := os.ReadFile(root + RootCA)
	if err != nil {
		return nil, fmt.Errorf("Proxmox : %w", err)
	}
	return New(base, token, node, ca)
}

// Guest est une VM ou un conteneur LXC.
type Guest struct {
	VMID   int
	Name   string
	Kind   string // KindLXC ou KindVM
	Status string // running, stopped…
	PID    int    // processus init d'un conteneur démarré (0 : inconnu)
}

// Running indique un invité démarré.
func (g Guest) Running() bool { return g.Status == "running" }

// flexInt lit un entier que l'API rend en nombre ou en chaîne selon les versions.
type flexInt int

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	n, err := strconv.Atoi(s)
	*f = flexInt(n)
	return err
}

// Guests liste les conteneurs LXC puis les VM du nœud.
func (c *Client) Guests(ctx context.Context) ([]Guest, error) {
	var out []Guest
	for _, kind := range []string{KindLXC, KindVM} {
		var env struct {
			Data []struct {
				VMID   flexInt `json:"vmid"`
				Name   string  `json:"name"`
				Status string  `json:"status"`
				PID    flexInt `json:"pid"`
			} `json:"data"`
		}
		if err := c.get(ctx, "/nodes/"+url.PathEscape(c.node)+"/"+kind, &env); err != nil {
			return nil, err
		}
		for _, d := range env.Data {
			out = append(out, Guest{VMID: int(d.VMID), Name: d.Name, Kind: kind, Status: d.Status, PID: int(d.PID)})
		}
	}
	return out, nil
}

func (c *Client) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/api2/json"+path, http.NoBody)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "PVEAPIToken="+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("Proxmox : %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return json.Unmarshal(raw, out)
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("Proxmox %s : HTTP %d (jeton refusé, ou sans le rôle PVEAuditor)", path, resp.StatusCode)
	}
	return fmt.Errorf("Proxmox %s : HTTP %d", path, resp.StatusCode)
}

// LocalNode : le nom du nœud local dans la grappe (son nom d'hôte court, comme Proxmox).
func LocalNode() string {
	h, _ := os.Hostname()
	short, _, _ := strings.Cut(h, ".")
	return short
}
