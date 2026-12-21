// Package coolify lit les ressources (applications, services, bases de données)
// déclarées dans Coolify, par son API v1, et les relie aux conteneurs Docker. Pour une base,
// il lit aussi ses sauvegardes planifiées et leur dernière exécution réussie.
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
	// Backup : les sauvegardes planifiées d'une base ; nil : non lues (autre genre de
	// ressource, Coolify plus ancien, jeton sans droit de lecture).
	Backup *Backup
}

// Backup : ce que Coolify dit des sauvegardes planifiées d'une base.
type Backup struct {
	Scheduled   int       // sauvegardes planifiées actives
	Runs        int       // exécutions lues, toutes planifications confondues
	LastSuccess time.Time // dernière exécution réussie (zéro : aucune)
	// NoRuns : une planification active est rendue sans ses exécutions (clé absente) : rien
	// n'est su de sa dernière réussite, ce n'est pas « jamais réussie ».
	NoRuns bool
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
				Backup:        c.backup(ctx, kind, it.UUID),
			})
		}
	}
	return out, nil
}

// apiBackup : une sauvegarde planifiée (GET /databases/{uuid}/backups, Coolify 4), avec ses
// exécutions.
type apiBackup struct {
	Enabled flexBool `json:"enabled"`
	// Executions : nil quand la clé manque (version qui ne les joint pas), vide sans exécution.
	Executions *[]apiExecution `json:"executions"`
}

type apiExecution struct {
	Status     string `json:"status"` // success, failed, running
	CreatedAt  string `json:"created_at"`
	FinishedAt string `json:"finished_at"`
}

// backup lit les sauvegardes planifiées d'une base ; nil quand l'API ne répond pas (Coolify
// plus ancien, jeton sans droit) : rien n'est alors dit de ses sauvegardes.
func (c *Client) backup(ctx context.Context, kind, uuid string) *Backup {
	if kind != "database" || uuid == "" {
		return nil
	}
	var items []apiBackup
	if err := c.get(ctx, "/api/v1/databases/"+url.PathEscape(uuid)+"/backups", &items); err != nil {
		return nil
	}
	b := &Backup{}
	for i := range items {
		it := &items[i]
		if it.Enabled {
			b.Scheduled++
			b.NoRuns = b.NoRuns || it.Executions == nil
		}
		if it.Executions != nil {
			b.Runs += len(*it.Executions)
		}
		if at := it.lastSuccess(); at.After(b.LastSuccess) {
			b.LastSuccess = at
		}
	}
	return b
}

// lastSuccess : la fin de la dernière exécution réussie (zéro : aucune).
func (it *apiBackup) lastSuccess() time.Time {
	var last time.Time
	if it.Executions == nil {
		return last
	}
	for _, e := range *it.Executions {
		if e.Status != "success" {
			continue
		}
		at := parseTime(e.FinishedAt)
		if at.IsZero() {
			at = parseTime(e.CreatedAt)
		}
		if at.After(last) {
			last = at
		}
	}
	return last
}

// parseTime : une date de l'API (ISO 8601, « 2024-05-01 10:00:00 » des versions plus anciennes).
func parseTime(s string) time.Time {
	for _, layout := range []string{time.RFC3339Nano, time.DateTime} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// flexBool : un booléen JSON, ou 0/1 (colonnes sans conversion des versions plus anciennes).
type flexBool bool

func (b *flexBool) UnmarshalJSON(data []byte) error {
	switch strings.Trim(string(data), `"`) {
	case "true", "1":
		*b = true
	default:
		*b = false
	}
	return nil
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
