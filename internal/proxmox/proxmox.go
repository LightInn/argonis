// Package proxmox lit les VM et conteneurs LXC d'un nœud Proxmox VE par son API locale, en
// lecture seule, avec un jeton d'API (« utilisateur@royaume!nom=secret », rôle PVEAuditor
// suffisant). Rien n'est exécuté dans les invités.
package proxmox

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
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
	// ProxyCert : le certificat que l'API présente à la place, s'il existe (ACME, importé).
	ProxyCert = "/etc/pve/local/pveproxy-ssl.pem"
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

// New ouvre un client sur l'API (base vide : DefaultURL). Le certificat du serveur doit être
// signé par l'autorité de la grappe (caPEM) ou être exactement l'un de pinnedPEM : le
// certificat ACME ou importé du nœud, dont le nom n'est pas 127.0.0.1. node est le nom du
// nœud local dans la grappe : seuls ses invités sont lus.
func New(base, token, node string, caPEM, pinnedPEM []byte) (*Client, error) {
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
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("Proxmox : adresse %q invalide (ARGONIS_PROXMOX_URL)", base)
	}
	pins := certsOf(pinnedPEM)
	host := u.Hostname()
	return &Client{
		base: strings.TrimRight(base, "/"), token: token, node: node,
		http: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				// La vérification est faite ci-dessous, en entier : autorité de la grappe et nom,
				// ou certificat épinglé à l'octet près.
				InsecureSkipVerify: true, //nolint:gosec // remplacée par VerifyConnection, jamais désactivée
				VerifyConnection: func(cs tls.ConnectionState) error {
					return verify(cs, pool, host, pins)
				},
			},
		}},
	}, nil
}

// verify accepte le serveur si son certificat est l'un des épinglés, ou s'il est signé par
// l'autorité de la grappe pour le nom visé.
func verify(cs tls.ConnectionState, roots *x509.CertPool, host string, pins [][]byte) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("aucun certificat présenté")
	}
	leaf := cs.PeerCertificates[0]
	for _, p := range pins {
		if bytes.Equal(p, leaf.Raw) {
			return nil
		}
	}
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: host}); err != nil {
		return fmt.Errorf("certificat de l'API non reconnu (ni signé par %s, ni celui de %s) : %w ; réglez ARGONIS_PROXMOX_URL sur le nom du nœud si son certificat est public", RootCA, ProxyCert, err)
	}
	return nil
}

// certsOf rend les certificats (DER) d'un PEM.
func certsOf(pemData []byte) [][]byte {
	var out [][]byte
	for rest := pemData; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}
		if b.Type == "CERTIFICATE" {
			out = append(out, b.Bytes)
		}
	}
}

// Open lit sous root l'autorité de la grappe, le certificat propre du nœud s'il en a un, et
// ouvre le client du nœud local.
func Open(root, base, token string) (*Client, error) {
	ca, err := os.ReadFile(filepath.Join(root, RootCA))
	if err != nil {
		return nil, fmt.Errorf("Proxmox : %w", err)
	}
	pinned, _ := os.ReadFile(filepath.Join(root, ProxyCert)) // facultatif
	return New(base, token, LocalNode(root), ca, pinned)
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

// LocalNode : le nom du nœud local dans la grappe, son nom d'hôte court comme pour Proxmox,
// lu sous root (collecteur dans un conteneur : le nom du conteneur n'est pas celui du nœud).
func LocalNode(root string) string {
	h := ""
	if b, err := os.ReadFile(filepath.Join(root, "etc/hostname")); err == nil {
		h = strings.TrimSpace(string(b))
	}
	if h == "" {
		h, _ = os.Hostname()
	}
	short, _, _ := strings.Cut(h, ".")
	return short
}
