// Package incus lit les instances (VM et conteneurs système) d'un hôte Incus par son
// API locale (socket unix) : liste, état, adresses, et lecture de fichiers dans
// l'instance. Rien n'est exécuté dans les instances.
package incus

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

// DefaultSockets sont les sockets cherchés, dans l'ordre.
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
		return nil, errors.New("socket Incus introuvable (ARGONIS_INCUS_SOCKET)")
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
	Pool         string   // pool de stockage du disque racine
}

// defaultProject est le projet Incus par défaut.
const defaultProject = "default"

// StoragePools est le dossier des pools de stockage d'Incus sur l'hôte.
const StoragePools = "/var/lib/incus/storage-pools"

// Rootfs rend le chemin, sur l'hôte, du système de fichiers d'un conteneur (pools dir, btrfs,
// zfs : monté là tant qu'il tourne), sous storage (StoragePools, éventuellement préfixé). Une
// machine virtuelle n'en a pas : son disque ne se lit que par l'agent.
func (i Instance) Rootfs(storage string) (string, bool) {
	if i.Type != "container" || i.Pool == "" || strings.Contains(i.Pool, "/") || strings.Contains(i.Name, "/") || strings.Contains(i.Project, "/") {
		return "", false
	}
	dir := i.Name
	if i.Project != "" && i.Project != defaultProject {
		dir = i.Project + "_" + i.Name
	}
	return storage + "/" + i.Pool + "/containers/" + dir + "/rootfs", true
}

// Running indique une instance démarrée.
func (i Instance) Running() bool { return strings.EqualFold(i.Status, "Running") }

// Instances liste les instances du projet.
func (c *Client) Instances(ctx context.Context) ([]Instance, error) {
	var env struct {
		Metadata []instanceJSON `json:"metadata"`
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
		in.Addresses = pickAddresses(m.globalIPv4())
		for _, d := range m.Devices {
			if d["type"] == "disk" && d["path"] == "/" {
				in.Pool = d["pool"]
			}
		}
		out = append(out, in)
	}
	return out, nil
}

// instanceJSON est une instance telle que l'API Incus la décrit (recursion=2).
type instanceJSON struct {
	Name         string                       `json:"name"`
	Project      string                       `json:"project"`
	Type         string                       `json:"type"`
	Status       string                       `json:"status"`
	Architecture string                       `json:"architecture"`
	Devices      map[string]map[string]string `json:"expanded_devices"`
	State        struct {
		Network map[string]struct {
			Addresses []struct {
				Family  string `json:"family"`
				Address string `json:"address"`
				Scope   string `json:"scope"`
			} `json:"addresses"`
		} `json:"network"`
	} `json:"state"`
}

// globalIPv4 regroupe les adresses IPv4 globales par interface.
func (m instanceJSON) globalIPv4() map[string][]string {
	ifaces := map[string][]string{}
	for ifname, n := range m.State.Network {
		for _, a := range n.Addresses {
			if a.Family == "inet" && a.Scope == "global" {
				ifaces[ifname] = append(ifaces[ifname], a.Address)
			}
		}
	}
	return ifaces
}

// ErrNotFound : le fichier n'existe pas dans l'instance.
var ErrNotFound = errors.New("fichier absent")

// ReadFile lit un fichier de l'instance (via l'agent pour une VM).
func (c *Client) ReadFile(ctx context.Context, in Instance, path string) ([]byte, error) {
	var raw []byte
	project := in.Project
	if project == "" {
		project = defaultProject
	}
	err := c.get(ctx, "/1.0/instances/"+url.PathEscape(in.Name)+"/files", url.Values{"path": {path}, "project": {project}}, nil, &raw)
	return raw, err
}

// FileStat décrit un fichier d'une instance sans le lire. Size vaut -1 quand Incus ne la donne pas.
type FileStat struct {
	Size    int64
	ModTime time.Time
	Type    string // file, directory, symlink
}

// ErrTooLarge : le fichier dépasse la taille qu'on accepte de lire.
var ErrTooLarge = errors.New("fichier trop gros")

func (c *Client) filesRequest(ctx context.Context, method string, in Instance, path string) (*http.Response, error) {
	project := in.Project
	if project == "" {
		project = defaultProject
	}
	q := url.Values{"path": {path}, "project": {project}}
	req, err := http.NewRequestWithContext(ctx, method, "http://incus/1.0/instances/"+url.PathEscape(in.Name)+"/files?"+q.Encode(), http.NoBody)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		return nil, ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("incus fichiers %s : HTTP %d", path, resp.StatusCode)
	}
	return resp, nil
}

// StatFile lit les en-têtes d'un fichier (HEAD) : date, type et, si Incus la donne, taille.
func (c *Client) StatFile(ctx context.Context, in Instance, path string) (FileStat, error) {
	resp, err := c.filesRequest(ctx, http.MethodHead, in, path)
	if err != nil {
		return FileStat{}, err
	}
	resp.Body.Close()
	st := FileStat{Size: -1, Type: resp.Header.Get("X-Incus-Type")}
	if resp.ContentLength >= 0 {
		st.Size = resp.ContentLength
	}
	if t, err := time.Parse(time.RFC3339, resp.Header.Get("X-Incus-Modified")); err == nil {
		st.ModTime = t
	}
	return st, nil
}

// ListDir liste les noms d'un dossier de l'instance, un seul niveau, triés.
func (c *Client) ListDir(ctx context.Context, in Instance, path string) ([]string, error) {
	resp, err := c.filesRequest(ctx, http.MethodGet, in, path)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out struct {
		Metadata []string `json:"metadata"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&out); err != nil {
		return nil, fmt.Errorf("liste de %s : %w", path, err)
	}
	sort.Strings(out.Metadata)
	return out.Metadata, nil
}

// ReadFileMax lit au plus max octets : au-delà de max+1 octets la connexion est coupée et
// ErrTooLarge rendu, sans jamais charger le fichier entier.
func (c *Client) ReadFileMax(ctx context.Context, in Instance, path string, limit int64) ([]byte, error) {
	resp, err := c.filesRequest(ctx, http.MethodGet, in, path)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, ErrTooLarge
	}
	return b, nil
}

// CopyFileMax copie un fichier de l'instance dans w, au fil de l'eau, sans le charger en
// mémoire : au-delà de limit octets la connexion est coupée et ErrTooLarge rendu (w a pu
// recevoir un début). Rend le nombre d'octets copiés.
func (c *Client) CopyFileMax(ctx context.Context, in Instance, path string, w io.Writer, limit int64) (int64, error) {
	resp, err := c.filesRequest(ctx, http.MethodGet, in, path)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	n, err := io.Copy(w, io.LimitReader(resp.Body, limit+1))
	switch {
	case err != nil:
		return n, err
	case n > limit:
		return n, ErrTooLarge
	}
	return n, nil
}

func (c *Client) get(ctx context.Context, path string, q url.Values, out any, raw *[]byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://incus"+path+"?"+q.Encode(), http.NoBody)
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

// Interfaces propres au réseau de pods ou aux conteneurs d'une VM k3s : leur adresse n'est
// pas celle de la VM (cni0 porte 10.42.0.1, la passerelle des pods, injoignable de l'hôte).
var virtualIfaces = []string{"lo", "cni", "flannel", "cali", "docker", "veth", "kube-", "cilium", "weave", "vxlan", "br-", "virbr"}

func virtualIface(name string) bool {
	for _, p := range virtualIfaces {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// pickAddresses range les adresses IPv4 d'une instance : celles des cartes réseau de la
// VM d'abord, par nom d'interface (ordre stable, une map Go n'en a pas), sans les interfaces
// virtuelles. S'il n'y a rien d'autre, on les garde toutes plutôt que de n'avoir aucune adresse.
func pickAddresses(ifaces map[string][]string) []string {
	names := make([]string, 0, len(ifaces))
	for n := range ifaces {
		names = append(names, n)
	}
	sort.Strings(names)
	var resolved, all []string
	for _, n := range names {
		all = append(all, ifaces[n]...)
		if !virtualIface(n) {
			resolved = append(resolved, ifaces[n]...)
		}
	}
	if len(resolved) > 0 {
		return resolved
	}
	return all
}
