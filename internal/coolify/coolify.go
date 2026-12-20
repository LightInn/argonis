// Package coolify lit les ressources (applications, services, bases de données)
// déclarées dans Coolify, par son API v1, et les relie aux conteneurs Docker.
package coolify

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Resource est une ressource Coolify.
type Resource struct {
	ID            int
	UUID          string
	Name          string
	Kind          string // application, service, database
	Project       string // "projet / environnement"
	FQDN          string
	Status        string
	GitRepository string
	BuildPack     string // application : nixpacks, dockerfile, dockercompose, dockerimage, static…
	GitBranch     string
	GitCommit     string
	// Link : adresse de la ressource dans l'interface de Coolify (vide si le projet ou
	// l'environnement n'ont pas pu être lus).
	Link string
}

// Client parle à l'API Coolify avec un jeton (Keys & Tokens > API tokens, lecture seule suffit).
type Client struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
}

// NewClient renvoie un client ; baseURL est l'adresse de l'instance (ex. http://localhost:8000).
func NewClient(baseURL, token string) *Client {
	return &Client{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		Token:      token,
		HTTPClient: &http.Client{Timeout: 30 * time.Second},
	}
}

type apiResource struct {
	ID            int    `json:"id"`
	UUID          string `json:"uuid"`
	Name          string `json:"name"`
	FQDN          string `json:"fqdn"`
	Status        string `json:"status"`
	EnvironmentID int    `json:"environment_id"`
	GitRepository string `json:"git_repository"`
	GitBranch     string `json:"git_branch"`
	GitCommitSHA  string `json:"git_commit_sha"`
	BuildPack     string `json:"build_pack"`
}

// gitRepo : le dépôt d'où la ressource est construite. Une application « Docker Image » n'en a
// pas : Coolify y laisse son dépôt par défaut (coollabsio/coolify), qui n'est pas le vôtre.
func (it *apiResource) gitRepo() string {
	if it.BuildPack == "dockerimage" {
		return ""
	}
	return it.GitRepository
}

// Resources renvoie toutes les applications, services et bases de données.
// Les noms de projets sont ajoutés quand l'API les fournit ; leur absence n'est pas une erreur.
func (c *Client) Resources(ctx context.Context) ([]Resource, error) {
	envs := c.environments(ctx)
	var out []Resource
	for _, kind := range []string{"application", "service", "database"} {
		var items []apiResource
		if err := c.get(ctx, "/api/v1/"+kind+"s", &items); err != nil {
			return nil, err
		}
		for _, it := range items {
			out = append(out, Resource{
				ID:            it.ID,
				UUID:          it.UUID,
				Name:          it.Name,
				Kind:          kind,
				Project:       envs[it.EnvironmentID].label,
				Link:          c.link(envs[it.EnvironmentID], kind, it.UUID),
				FQDN:          it.FQDN,
				Status:        it.Status,
				GitRepository: it.gitRepo(),
				BuildPack:     it.BuildPack,
				GitBranch:     it.GitBranch,
				GitCommit:     it.GitCommitSHA,
			})
		}
	}
	return out, nil
}

type envInfo struct {
	label, project, uuid, name string
}

// link : /project/{projet}/environment/{environnement}/{genre}/{ressource} (Coolify 4 ;
// les versions qui n'exposent pas l'uuid d'environnement utilisent son nom).
func (c *Client) link(e envInfo, kind, uuid string) string {
	if e.project == "" || uuid == "" {
		return ""
	}
	env := "environment/" + url.PathEscape(e.uuid)
	if e.uuid == "" {
		env = url.PathEscape(e.name)
	}
	return c.BaseURL + "/project/" + url.PathEscape(e.project) + "/" + env + "/" + kind + "/" + url.PathEscape(uuid)
}

// environments associe l'id d'environnement à son projet et son nom.
func (c *Client) environments(ctx context.Context) map[int]envInfo {
	out := map[int]envInfo{}
	var projects []struct {
		UUID string `json:"uuid"`
		Name string `json:"name"`
	}
	if err := c.get(ctx, "/api/v1/projects", &projects); err != nil {
		return out
	}
	for _, p := range projects {
		var envs []struct {
			ID   int    `json:"id"`
			UUID string `json:"uuid"`
			Name string `json:"name"`
		}
		if err := c.get(ctx, "/api/v1/projects/"+url.PathEscape(p.UUID)+"/environments", &envs); err != nil {
			continue
		}
		for _, e := range envs {
			out[e.ID] = envInfo{label: p.Name + " / " + e.Name, project: p.UUID, uuid: e.UUID, name: e.Name}
		}
	}
	return out
}

func (c *Client) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path, http.NoBody)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("coolify %s: %w", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return fmt.Errorf("coolify %s: %w", path, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("coolify %s: HTTP %d", path, resp.StatusCode)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("coolify %s: réponse illisible: %w", path, err)
	}
	return nil
}

// Match trouve la ressource Coolify d'un conteneur. Coolify nomme ses conteneurs
// d'après l'UUID de la ressource (application "<uuid>-<horodatage>", base "<uuid>",
// service "<nom>-<uuid>") et pose le label coolify.applicationId sur les applications.
func Match(containerName string, labels map[string]string, resources []Resource) (Resource, bool) {
	for _, r := range resources {
		if r.UUID != "" && strings.Contains(containerName, r.UUID) {
			return r, true
		}
	}
	if id, err := strconv.Atoi(labels["coolify.applicationId"]); err == nil {
		for _, r := range resources {
			if r.Kind == "application" && r.ID == id {
				return r, true
			}
		}
	}
	return Resource{}, false
}

// IsPlatform indique un conteneur de Coolify lui-même (coolify, coolify-db, coolify-proxy…).
func IsPlatform(containerName string) bool {
	return containerName == "coolify" || strings.HasPrefix(containerName, "coolify-")
}
