// Package incus lit les instances (VM et conteneurs système) d'un hôte Incus par son
// API locale (socket unix) : liste, état, adresses, et lecture de fichiers dans
// l'instance. Rien n'est exécuté dans les instances.
package incus

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Sockets cherchés, dans l'ordre.
var DefaultSockets = []string{"/var/lib/incus/unix.socket", "/run/incus/unix.socket"}

// Client parle à l'API Incus.
type Client struct {
	http *http.Client
	// Project restreint au projet Incus donné ; vide : tous les projets.
	Project string
}

// Detect renvoie le premier socket Incus présent.
func Detect() string {
	for _, s := range DefaultSockets {
		if st, err := os.Stat(s); err == nil && st.Mode()&os.ModeSocket != 0 {
			return s
		}
	}
	return ""
}

// New ouvre un client sur le socket unix (vide : détection).
func New(socket, project string) (*Client, error) {
	if socket == "" {
		socket = Detect()
	}
	if socket == "" {
		return nil, fmt.Errorf("socket Incus introuvable (ARGONIS_INCUS_SOCKET)")
	}
	return &Client{Project: project, http: &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}}, nil
}

// Instance est une VM ou un conteneur système.
type Instance struct {
	Name         string
	Project      string // projet Incus
	Type         string // virtual-machine ou container
	Status       string // Running, Stopped…
	Architecture string
	Addresses    []string // IPv4 globales
}

// Running indique une instance démarrée.
func (i Instance) Running() bool { return strings.EqualFold(i.Status, "Running") }

// Instances liste les instances du projet.
func (c *Client) Instances(ctx context.Context) ([]Instance, error) {
	var env struct {
		Metadata []struct {
			Name         string `json:"name"`
			Project      string `json:"project"`
			Type         string `json:"type"`
			Status       string `json:"status"`
			Architecture string `json:"architecture"`
			State        struct {
				Network map[string]struct {
					Addresses []struct {
						Family  string `json:"family"`
						Address string `json:"address"`
						Scope   string `json:"scope"`
					} `json:"addresses"`
				} `json:"network"`
			} `json:"state"`
		} `json:"metadata"`
	}
	q := url.Values{"recursion": {"2"}}
	if c.Project != "" {
		q.Set("project", c.Project)
	} else {
		q.Set("all-projects", "true")
	}
	if err := c.get(ctx, "/1.0/instances", q, &env, nil); err != nil {
		return nil, err
	}
	var out []Instance
	for _, m := range env.Metadata {
		in := Instance{Name: m.Name, Project: m.Project, Type: m.Type, Status: m.Status, Architecture: m.Architecture}
		if in.Project == "" {
			in.Project = c.Project
		}
		for _, n := range m.State.Network {
			for _, a := range n.Addresses {
				if a.Family == "inet" && a.Scope == "global" {
					in.Addresses = append(in.Addresses, a.Address)
				}
			}
		}
		out = append(out, in)
	}
	return out, nil
}

// ErrNotFound : le fichier n'existe pas dans l'instance.
var ErrNotFound = fmt.Errorf("fichier absent")

// ReadFile lit un fichier de l'instance (via l'agent pour une VM).
func (c *Client) ReadFile(ctx context.Context, in Instance, path string) ([]byte, error) {
	var raw []byte
	project := in.Project
	if project == "" {
		project = "default"
	}
	err := c.get(ctx, "/1.0/instances/"+url.PathEscape(in.Name)+"/files", url.Values{"path": {path}, "project": {project}}, nil, &raw)
	return raw, err
}

func (c *Client) get(ctx context.Context, path string, q url.Values, out any, raw *[]byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://incus"+path+"?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusNotFound {
		return ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("incus %s : HTTP %d : %s", path, resp.StatusCode, strings.TrimSpace(string(b[:min(len(b), 200)])))
	}
	if raw != nil {
		*raw = b
		return nil
	}
	return json.Unmarshal(b, out)
}
