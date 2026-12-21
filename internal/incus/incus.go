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
	"path"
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
	// PID : le processus init d'un conteneur démarré, vu de l'hôte (0 : inconnu, ou VM).
	PID int
}

// DefaultProject est le projet Incus par défaut.
const DefaultProject = "default"

// TypeContainer : une instance conteneur (l'autre type est virtual-machine).
const TypeContainer = "container"

// StoragePools est le dossier des pools de stockage d'Incus sur l'hôte.
const StoragePools = "/var/lib/incus/storage-pools"

// Rootfs rend le chemin, sur l'hôte, du système de fichiers d'un conteneur (pools dir, btrfs,
// zfs : monté là tant qu'il tourne), sous storage (StoragePools, éventuellement préfixé). Une
// machine virtuelle n'en a pas : son disque ne se lit que par l'agent.
func (i Instance) Rootfs(storage string) (string, bool) {
	if i.Type != TypeContainer || i.Pool == "" || strings.Contains(i.Pool, "/") || strings.Contains(i.Name, "/") || strings.Contains(i.Project, "/") {
		return "", false
	}
	dir := i.Name
	if i.Project != "" && i.Project != DefaultProject {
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
	if err := c.get(ctx, "/1.0/instances", q, &env); err != nil {
		return nil, err
	}
	var out []Instance
	for _, m := range env.Metadata {
		in := Instance{Name: m.Name, Project: m.Project, Type: m.Type, Status: m.Status, Architecture: m.Architecture}
		if in.Project == "" {
			in.Project = c.Project
		}
		in.Addresses = pickAddresses(m.globalIPv4())
		if m.Type == TypeContainer {
			in.PID = m.State.Pid
		}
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
		Pid     int `json:"pid"`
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

// ReadFile lit un fichier de l'instance (via l'agent pour une VM), liens suivis.
func (c *Client) ReadFile(ctx context.Context, in Instance, file string) ([]byte, error) {
	resp, err := c.filesRequest(ctx, http.MethodGet, in, file)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, 256<<20))
}

// FileStat décrit un fichier d'une instance sans le lire. Size vaut -1 quand Incus ne la donne pas.
type FileStat struct {
	Size    int64
	ModTime time.Time
	Type    string // file, directory, symlink
}

// ErrTooLarge : le fichier dépasse la taille qu'on accepte de lire.
var ErrTooLarge = errors.New("fichier trop gros")

// ErrNotRegular : le chemin mène à un périphérique (/dev/null d'une unité masquée…), que la
// machine elle-même ne lirait pas comme un fichier.
var ErrNotRegular = errors.New("ce n'est pas un fichier normal")

// ErrLinkLoop : plus de maxLinks liens symboliques à suivre (une boucle).
var ErrLinkLoop = errors.New("liens symboliques en boucle")

// maxLinks : liens symboliques suivis au plus pour un chemin (Linux en suit 40 ; une chaîne plus
// longue que celle-ci n'est pas celle d'un système installé, mais une boucle).
const maxLinks = 8

// filesRequest demande un fichier de l'instance en suivant ses liens symboliques, comme la
// machine le lirait : l'API des fichiers d'Incus rend un lien tel quel (sa cible comme contenu,
// X-Incus-Type: symlink). Debian et Alpine livrent /etc/os-release en lien vers
// ../usr/lib/os-release : lu sans le suivre, la distribution serait inconnue. Une cible relative
// part du dossier du lien ; « .. » s'arrête à la racine de l'instance, comme dedans : on ne
// sort jamais de l'instance. Les dossiers intermédiaires, eux, sont suivis par Incus.
func (c *Client) filesRequest(ctx context.Context, method string, in Instance, p string) (*http.Response, error) {
	for range maxLinks + 1 {
		if strings.HasPrefix(p, "/dev/") {
			return nil, fmt.Errorf("%s : %w", p, ErrNotRegular)
		}
		resp, err := c.filesOnce(ctx, method, in, p)
		if err != nil || resp.Header.Get("X-Incus-Type") != "symlink" {
			return resp, err
		}
		target, err := c.linkTarget(ctx, resp, in, p)
		if err != nil {
			return nil, err
		}
		if path.IsAbs(target) {
			p = path.Clean(target)
		} else {
			p = path.Join(path.Dir(p), target)
		}
	}
	return nil, fmt.Errorf("incus fichiers : plus de %d liens symboliques à suivre : %w", maxLinks, ErrLinkLoop)
}

// linkTarget lit la cible d'un lien dans la réponse (une requête HEAD n'a pas de corps : le
// lien est alors relu).
func (c *Client) linkTarget(ctx context.Context, resp *http.Response, in Instance, p string) (string, error) {
	if resp.Request != nil && resp.Request.Method == http.MethodHead {
		resp.Body.Close()
		var err error
		if resp, err = c.filesOnce(ctx, http.MethodGet, in, p); err != nil {
			return "", err
		}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	if len(b) == 0 {
		return "", fmt.Errorf("incus fichiers %s : lien sans cible", p)
	}
	return string(b), nil
}

func (c *Client) filesOnce(ctx context.Context, method string, in Instance, file string) (*http.Response, error) {
	project := in.Project
	if project == "" {
		project = DefaultProject
	}
	q := url.Values{"path": {file}, "project": {project}}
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
		return nil, fmt.Errorf("incus fichiers %s : HTTP %d", file, resp.StatusCode)
	}
	return resp, nil
}

// StatFile lit les en-têtes d'un fichier (HEAD) : date, type et, si Incus la donne, taille.
func (c *Client) StatFile(ctx context.Context, in Instance, file string) (FileStat, error) {
	resp, err := c.filesRequest(ctx, http.MethodHead, in, file)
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
func (c *Client) ListDir(ctx context.Context, in Instance, file string) ([]string, error) {
	resp, err := c.filesRequest(ctx, http.MethodGet, in, file)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out struct {
		Metadata []string `json:"metadata"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&out); err != nil {
		return nil, fmt.Errorf("liste de %s : %w", file, err)
	}
	sort.Strings(out.Metadata)
	return out.Metadata, nil
}

// ReadFileMax lit au plus max octets : au-delà de max+1 octets la connexion est coupée et
// ErrTooLarge rendu, sans jamais charger le fichier entier.
func (c *Client) ReadFileMax(ctx context.Context, in Instance, file string, limit int64) ([]byte, error) {
	resp, err := c.filesRequest(ctx, http.MethodGet, in, file)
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
func (c *Client) CopyFileMax(ctx context.Context, in Instance, file string, w io.Writer, limit int64) (int64, error) {
	resp, err := c.filesRequest(ctx, http.MethodGet, in, file)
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

func (c *Client) get(ctx context.Context, endpoint string, q url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://incus"+endpoint+"?"+q.Encode(), http.NoBody)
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
		return fmt.Errorf("incus %s : HTTP %d : %s", endpoint, resp.StatusCode, strings.TrimSpace(string(b[:min(len(b), 200)])))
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
