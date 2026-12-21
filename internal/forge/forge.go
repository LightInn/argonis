// Package forge lit les dépôts d'une forge GitLab ou Forgejo (Gitea) avec un jeton en lecture :
// la liste des dépôts visibles, et la vérification d'un dépôt. Sans logique métier : le
// collecteur s'en sert pour le catalogue des dépôts et le test du connecteur. Le jeton passe
// par un en-tête, jamais par l'adresse, et n'apparaît dans aucun message.
package forge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Types de forge.
const (
	GitLab  = "gitlab"
	Forgejo = "forgejo" // Forgejo, Gitea, Codeberg : la même API
)

// Kinds : les types de forge, dans l'ordre des réglages.
var Kinds = []string{GitLab, Forgejo}

// Client lit une forge. Base : son adresse (https://gitlab.com, https://codeberg.org).
type Client struct {
	Kind, Base, Token string
	HTTP              *http.Client
	UserAgent         string
}

// Repo est un dépôt que le jeton peut lire.
type Repo struct {
	FullName string // « groupe/nom » (GitLab : sous-groupes compris)
	Branch   string // branche principale
	Private  bool
	CloneURL string // adresse https de clonage
}

// Error est une réponse de la forge, dite pour être corrigée : quoi faire, pas un code HTTP.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return e.Message }

// maxPages borne la liste des dépôts d'un jeton (100 par page sur GitLab, 50 sur Forgejo).
const maxPages = 10

func (c *Client) base() string { return strings.TrimRight(c.Base, "/") }

// Name : la forge telle que l'utilisateur la connaît (« GitLab gitlab.com »).
func (c *Client) Name() string {
	host := c.base()
	if u, err := url.Parse(host); err == nil && u.Host != "" {
		host = u.Host
	}
	if c.Kind == GitLab {
		return "GitLab " + host
	}
	return "Forgejo " + host
}

// Repos liste les dépôts non archivés que le jeton peut lire.
func (c *Client) Repos(ctx context.Context) ([]Repo, error) {
	if c.Kind == GitLab {
		if err := c.gitlabScopes(ctx); err != nil {
			return nil, err
		}
	}
	var out []Repo
	for page := 1; page <= maxPages; page++ {
		rs, more, err := c.reposPage(ctx, page)
		if err != nil {
			return nil, err
		}
		out = append(out, rs...)
		if !more {
			break
		}
	}
	return out, nil
}

// Check vérifie qu'un dépôt (« groupe/nom ») est lisible avec ce jeton.
func (c *Client) Check(ctx context.Context, path string) (Repo, error) {
	path = strings.Trim(strings.TrimSuffix(path, ".git"), "/")
	if c.Kind == GitLab {
		if err := c.gitlabScopes(ctx); err != nil {
			return Repo{}, err
		}
		var p gitlabProject
		if err := c.get(ctx, "/api/v4/projects/"+url.PathEscape(path), &p, path); err != nil {
			return Repo{}, err
		}
		return p.repo(), nil
	}
	var r forgejoRepo
	if err := c.get(ctx, "/api/v1/repos/"+path, &r, path); err != nil {
		return Repo{}, err
	}
	return r.repo(), nil
}

// GroupRepos liste les dépôts non archivés d'une organisation (Forgejo) ou d'un groupe
// (GitLab, sous-groupes compris), y compris ceux créés après coup : c'est la ligne
// « gitlab:groupe/* » ou « forgejo:organisation/* » de la liste des dépôts. Un compte
// personnel (« forgejo:moi/* », « gitlab:moi/* ») se lit aussi.
func (c *Client) GroupRepos(ctx context.Context, group string) ([]Repo, error) {
	group = strings.Trim(group, "/")
	if c.Kind == GitLab {
		if err := c.gitlabScopes(ctx); err != nil {
			return nil, err
		}
	}
	var out []Repo
	for page := 1; page <= maxPages; page++ {
		rs, more, err := c.groupPage(ctx, group, page)
		if err != nil {
			return nil, err
		}
		out = append(out, rs...)
		if !more {
			break
		}
	}
	return out, nil
}

// groupPage lit une page des dépôts d'un groupe. Un nom qui n'est ni une organisation ni un
// groupe est relu comme un compte.
func (c *Client) groupPage(ctx context.Context, group string, page int) ([]Repo, bool, error) {
	p := strconv.Itoa(page)
	if c.Kind == GitLab {
		var ps []gitlabProject
		q := "/projects?include_subgroups=true&archived=false&per_page=100&page=" + p
		err := c.getOrUser(ctx, "/api/v4/groups/", "/api/v4/users/", group, q, &ps)
		rs := make([]Repo, 0, len(ps))
		for _, pr := range ps {
			if !pr.Archived {
				rs = append(rs, pr.repo())
			}
		}
		return rs, len(ps) == 100, err
	}
	var fs []forgejoRepo
	err := c.getOrUser(ctx, "/api/v1/orgs/", "/api/v1/users/", group, "/repos?limit=50&page="+p, &fs)
	rs := make([]Repo, 0, len(fs))
	for _, f := range fs {
		if !f.Archived {
			rs = append(rs, f.repo())
		}
	}
	return rs, len(fs) == 50, err
}

// getOrUser lit la liste d'une organisation ou d'un groupe (org + nom + rest), puis, s'il n'en
// existe pas sous ce nom, celle d'un compte (user + nom + rest). Un sous-groupe GitLab n'est
// jamais un compte.
func (c *Client) getOrUser(ctx context.Context, org, user, group, rest string, out any) error {
	what := "groupe " + group
	err := c.get(ctx, org+url.PathEscape(group)+rest, out, what)
	var fe *Error
	if errors.As(err, &fe) && fe.Status == http.StatusNotFound && !strings.Contains(group, "/") {
		err = c.get(ctx, user+url.PathEscape(group)+rest, out, what)
	}
	return err
}

type gitlabProject struct {
	Path       string `json:"path_with_namespace"`
	Branch     string `json:"default_branch"`
	Visibility string `json:"visibility"`
	Clone      string `json:"http_url_to_repo"`
	Archived   bool   `json:"archived"`
}

func (p gitlabProject) repo() Repo {
	return Repo{FullName: p.Path, Branch: p.Branch, Private: p.Visibility != "public", CloneURL: p.Clone}
}

type forgejoRepo struct {
	FullName string `json:"full_name"`
	Branch   string `json:"default_branch"`
	Private  bool   `json:"private"`
	Clone    string `json:"clone_url"`
	Archived bool   `json:"archived"`
}

func (r forgejoRepo) repo() Repo {
	return Repo{FullName: r.FullName, Branch: r.Branch, Private: r.Private, CloneURL: r.Clone}
}

func (c *Client) reposPage(ctx context.Context, page int) (rs []Repo, more bool, err error) {
	if c.Kind == GitLab {
		var ps []gitlabProject
		q := "/api/v4/projects?membership=true&archived=false&order_by=last_activity_at&per_page=100&page=" + strconv.Itoa(page)
		if err := c.get(ctx, q, &ps, ""); err != nil {
			return nil, false, err
		}
		for _, p := range ps {
			rs = append(rs, p.repo())
		}
		return rs, len(ps) == 100, nil
	}
	var fs []forgejoRepo
	if err := c.get(ctx, "/api/v1/user/repos?limit=50&page="+strconv.Itoa(page), &fs, ""); err != nil {
		return nil, false, err
	}
	for _, f := range fs {
		if !f.Archived {
			rs = append(rs, f.repo())
		}
	}
	return rs, len(fs) == 50, nil
}

// gitlabScopes vérifie le jeton GitLab lui-même : actif, pas expiré, et ses droits. Sans
// read_repository, la liste s'affiche mais le clone échoue : mieux vaut le dire tout de suite.
func (c *Client) gitlabScopes(ctx context.Context) error {
	var t struct {
		Active    bool     `json:"active"`
		Revoked   bool     `json:"revoked"`
		ExpiresAt string   `json:"expires_at"`
		Scopes    []string `json:"scopes"`
	}
	if err := c.get(ctx, "/api/v4/personal_access_tokens/self", &t, ""); err != nil {
		var fe *Error
		if errors.As(err, &fe) && fe.Status == http.StatusNotFound {
			return nil // GitLab ancien (avant 15.5) : la liste dira le reste
		}
		return err
	}
	if exp, err := time.Parse(time.DateOnly, t.ExpiresAt); (err == nil && !exp.After(time.Now())) || t.Revoked || !t.Active {
		return &Error{Status: http.StatusUnauthorized, Message: "jeton expiré ou révoqué : créez-en un nouveau (" + c.TokenLink() + ")"}
	}
	has := map[string]bool{}
	for _, s := range t.Scopes {
		has[s] = true
	}
	var missing []string
	if !has["api"] && !has["read_api"] {
		missing = append(missing, "read_api")
	}
	if !has["api"] && !has["read_repository"] {
		missing = append(missing, "read_repository")
	}
	if len(missing) > 0 {
		return &Error{Status: http.StatusForbidden, Message: "droit manquant au jeton : " + strings.Join(missing, ", ") + " — recréez-le avec ces cases cochées (" + c.TokenLink() + ")"}
	}
	return nil
}

// Secure dit si le jeton peut partir vers cette adresse : en https, ou en http vers cette
// machine même (une forge de test), jamais en clair sur le réseau.
func Secure(base string) bool {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		h := u.Hostname()
		ip := net.ParseIP(h)
		return h == "localhost" || (ip != nil && ip.IsLoopback())
	}
	return false
}

// ErrInsecure : une forge en http:// sur le réseau. Le jeton n'y est pas envoyé.
var ErrInsecure = &Error{Message: "forge en http:// : le jeton partirait en clair. Donnez son adresse https:// (seule une forge sur cette machine, http://localhost, est acceptée en http)"}

func (c *Client) get(ctx context.Context, path string, out any, repo string) error {
	if !Secure(c.base()) {
		return ErrInsecure
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base()+path, http.NoBody)
	if err != nil {
		return &Error{Message: "adresse de la forge invalide : " + c.base()}
	}
	if c.Kind == GitLab {
		req.Header.Set("PRIVATE-TOKEN", c.Token)
	} else {
		req.Header.Set("Authorization", "token "+c.Token)
	}
	req.Header.Set("Accept", "application/json")
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return &Error{Message: fmt.Sprintf("%s injoignable : %v — vérifiez l'adresse de la forge", c.Name(), err)}
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode != http.StatusOK {
		return c.explain(resp.StatusCode, raw, repo)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return &Error{Message: c.Name() + " : réponse illisible — est-ce bien une forge " + c.Kind + " ?"}
	}
	return nil
}

// explain dit quoi corriger, d'après la réponse de la forge.
func (c *Client) explain(status int, raw []byte, repo string) error {
	e := &Error{Status: status}
	body := strings.ToLower(string(raw))
	switch {
	case status == http.StatusUnauthorized:
		e.Message = "jeton refusé par " + c.Name() + " : expiré, révoqué ou mal copié — créez-en un nouveau (" + c.TokenLink() + ")"
	case status == http.StatusForbidden && (strings.Contains(body, "scope") || strings.Contains(body, "insufficient")):
		e.Message = "droit manquant au jeton : il lui faut " + strings.Join(Rights(c.Kind), ", ") + " (" + c.TokenLink() + ")"
	case status == http.StatusForbidden:
		e.Message = c.Name() + " refuse l'accès (403) : le jeton doit avoir " + strings.Join(Rights(c.Kind), ", ")
	case status == http.StatusNotFound && strings.HasPrefix(repo, "groupe "):
		e.Message = strings.TrimPrefix(repo, "groupe ") + " introuvable sur " + c.Name() + " : vérifiez le nom de l'organisation ou du groupe, ou que le compte du jeton y a accès"
	case status == http.StatusNotFound && repo != "":
		e.Message = "dépôt " + repo + " introuvable : vérifiez son nom, ou que le compte du jeton y a accès"
	case status == http.StatusNotFound:
		e.Message = "rien à cette adresse : vérifiez l'adresse de la forge (" + c.base() + ") et son type (" + c.Kind + ")"
	default:
		e.Message = fmt.Sprintf("%s a répondu %d", c.Name(), status)
	}
	return e
}

// Rights : les droits minimaux du jeton, tels que la forge les nomme.
func Rights(kind string) []string {
	if kind == GitLab {
		return []string{"read_api", "read_repository"}
	}
	return []string{"repository : Read", "user : Read"}
}

// TokenLink : la page de création d'un jeton, pré-remplie quand la forge le permet (GitLab :
// nom et droits cochés).
func (c *Client) TokenLink() string { return TokenLink(c.Kind, c.Base) }

// TokenLink : voir Client.TokenLink.
func TokenLink(kind, base string) string {
	base = strings.TrimRight(base, "/")
	if kind == GitLab {
		return base + "/-/user_settings/personal_access_tokens?name=Argonis&scopes=read_api,read_repository"
	}
	return base + "/user/settings/applications"
}
