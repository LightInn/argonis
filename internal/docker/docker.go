// Package docker liste les conteneurs de l'hôte et exporte leurs images
// par l'API Docker (client Go officiel).
package docker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

// Container résume un conteneur.
type Container struct {
	ID          string
	Name        string
	Image       string // référence telle que lancée (ex. "nginx:1.27")
	ImageID     string // sha256:…
	State       string
	Labels      map[string]string
	PublicPorts []string // ex. "0.0.0.0:443->443/tcp"
	Own         bool     // désigné comme développé par l'utilisateur (annotation Kubernetes)
	// Digest : condensat de l'image dans son registre (« sha256:… », celui que le tag désignait
	// au moment où elle a été téléchargée). Vide pour une image construite sur place.
	Digest string
	// Pod : conteneur d'un pod Kubernetes, lu par l'API du cluster.
	Pod bool
	// TagMoved : le conteneur tourne sur une image que son tag ne désigne plus : une image plus
	// récente a été téléchargée sous ce nom depuis (elle est sur la machine), le conteneur n'a pas
	// été recréé dessus. Docker liste alors l'identifiant de l'image au lieu de sa référence.
	TagMoved bool
	// RuntimeIDs : pour un pod, les identifiants, dans le moteur du nœud, des conteneurs
	// qu'il recouvre (une réplique chacun). Un Docker de la même machine qui les liste
	// aussi (k3s lancé avec --docker) les cède au pod.
	RuntimeIDs []string
}

// Client accède au démon Docker (DOCKER_HOST ou /var/run/docker.sock).
type Client struct {
	c *client.Client
}

// New ouvre le client avec la configuration d'environnement standard.
func New() (*Client, error) {
	c, err := client.New(client.FromEnv)
	if err != nil {
		return nil, err
	}
	return &Client{c: c}, nil
}

// Close libère le client.
func (d *Client) Close() error { return d.c.Close() }

// Containers liste tous les conteneurs, arrêtés compris.
func (d *Client) Containers(ctx context.Context) ([]Container, error) {
	res, err := d.c.ContainerList(ctx, client.ContainerListOptions{All: true})
	if err != nil {
		return nil, fmt.Errorf("docker: liste des conteneurs: %w", err)
	}
	out := make([]Container, 0, len(res.Items))
	digests := map[string][]string{} // image → condensats de registre, lus une fois par image
	for _, s := range res.Items {
		c := Container{
			ID:      s.ID,
			Image:   s.Image,
			ImageID: s.ImageID,
			State:   string(s.State),
			Labels:  s.Labels,
		}
		if len(s.Names) > 0 {
			c.Name = strings.TrimPrefix(s.Names[0], "/")
		}
		c.PublicPorts = publicPorts(s.Ports)
		if IsImageID(c.Image) {
			c.Image, c.TagMoved = d.launchedRef(ctx, s.ID, s.ImageID)
		}
		if _, ok := digests[s.ImageID]; !ok {
			digests[s.ImageID] = d.repoDigests(ctx, s.ImageID)
		}
		c.Digest = RepoDigest(c.Image, digests[s.ImageID])
		out = append(out, c)
	}
	return out, nil
}

// IsImageID : la référence n'est que l'identifiant d'une image (« sha256:… »), sans nom ni tag.
func IsImageID(ref string) bool { return strings.HasPrefix(ref, "sha256:") }

// launchedRef : la référence avec laquelle le conteneur a été lancé (Config.Image), quand la
// liste ne donne que l'identifiant de son image ; moved dit que ce tag désigne maintenant une
// autre image présente sur la machine. Une référence introuvable laisse l'identifiant.
func (d *Client) launchedRef(ctx context.Context, containerID, imageID string) (ref string, moved bool) {
	res, err := d.c.ContainerInspect(ctx, containerID, client.ContainerInspectOptions{})
	if err != nil || res.Container.Config == nil {
		return imageID, false
	}
	return RetaggedRef(res.Container.Config.Image, imageID, func(ref string) string {
		ins, err := d.c.ImageInspect(ctx, ref)
		if err != nil {
			return ""
		}
		return ins.ID
	})
}

// RetaggedRef : ref, la référence du lancement, si elle a un nom (sinon l'identifiant), et si
// son tag désigne localement (localID, "" : aucune image) une autre image que imageID.
func RetaggedRef(ref, imageID string, localID func(string) string) (string, bool) {
	if ref == "" || IsImageID(ref) {
		return imageID, false
	}
	id := localID(ref)
	return ref, id != "" && id != imageID
}

// publicPorts : les ports publiés sur l'hôte (« 0.0.0.0:443->443/tcp »), sans doublon.
func publicPorts(ports []container.PortSummary) []string {
	var out []string
	for _, p := range ports {
		if p.PublicPort == 0 {
			continue
		}
		ip := "0.0.0.0"
		if p.IP.IsValid() {
			ip = p.IP.String()
		}
		pp := fmt.Sprintf("%s:%d->%d/%s", ip, p.PublicPort, p.PrivatePort, p.Type)
		if !slices.Contains(out, pp) {
			out = append(out, pp)
		}
	}
	return out
}

// repoDigests : les condensats de registre d'une image locale (nil si elle n'en a pas ou si le
// démon ne répond pas : la comparaison au registre est alors simplement sautée).
func (d *Client) repoDigests(ctx context.Context, imageID string) []string {
	if imageID == "" {
		return nil
	}
	ins, err := d.c.ImageInspect(ctx, imageID)
	if err != nil {
		return nil
	}
	return ins.RepoDigests
}

// RepoDigest choisit, parmi les condensats de registre d'une image (« dépôt@sha256:… »), celui
// du dépôt d'où le conteneur a été lancé ; à défaut le seul connu. "" si aucun ne convient.
func RepoDigest(image string, repoDigests []string) string {
	want := repoName(image)
	only := ""
	for _, rd := range repoDigests {
		repo, dg, ok := strings.Cut(rd, "@")
		if !ok {
			continue
		}
		if repoName(repo) == want {
			return dg
		}
		only = dg
	}
	if len(repoDigests) == 1 {
		return only
	}
	return ""
}

// repoName : le dépôt d'une référence, sans tag ni condensat, sous la même écriture pour
// « nginx », « docker.io/library/nginx » et « index.docker.io/library/nginx ».
func repoName(ref string) string {
	ref, _, _ = strings.Cut(strings.ToLower(ref), "@")
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		ref = ref[:i]
	}
	for _, p := range []string{"index.docker.io/", "registry-1.docker.io/", "docker.io/"} {
		ref = strings.TrimPrefix(ref, p)
	}
	return strings.TrimPrefix(ref, "library/")
}

// SaveImage écrit l'image (équivalent de `docker save`) dans un fichier temporaire
// de dir et renvoie son chemin. L'appelant doit le supprimer.
func (d *Client) SaveImage(ctx context.Context, imageID, dir string) (string, error) {
	r, err := d.c.ImageSave(ctx, []string{imageID})
	if err != nil {
		return "", fmt.Errorf("docker: export de %s: %w", imageID, err)
	}
	defer r.Close()
	f, err := os.CreateTemp(dir, "argonis-image-*.tar")
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(f, r); err != nil {
		return "", errors.Join(fmt.Errorf("docker: export de %s: %w", imageID, err), f.Close(), os.Remove(f.Name()))
	}
	if err := f.Close(); err != nil {
		return "", errors.Join(err, os.Remove(f.Name()))
	}
	return f.Name(), nil
}
