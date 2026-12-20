package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// Repo est un dépôt que le jeton peut lire.
type Repo struct {
	FullName string `json:"full_name"` // « organisation/nom »
	Branch   string `json:"default_branch"`
	Private  bool   `json:"private"`
	Archived bool   `json:"archived"`
}

// maxRepoPages borne la liste des dépôts d'un jeton (100 par page).
const maxRepoPages = 10

// Repos liste les dépôts non archivés que le jeton peut lire : les siens, ceux de ses
// organisations et ceux où il collabore ; pour un jeton « fine-grained », ceux de son
// « Repository access ». Les plus récemment modifiés d'abord, au plus 1000.
func (c *Client) Repos(ctx context.Context) ([]Repo, error) {
	var out []Repo
	for page := 1; page <= maxRepoPages; page++ {
		var rs []Repo
		path := fmt.Sprintf("/user/repos?per_page=100&sort=pushed&page=%d", page)
		if err := c.do(ctx, "GET", path, nil, &rs); err != nil {
			return nil, err
		}
		for _, r := range rs {
			if !r.Archived && r.FullName != "" {
				out = append(out, r)
			}
		}
		if len(rs) < 100 {
			break
		}
	}
	return out, nil
}

// Droits d'un jeton « fine-grained » dont Argonis a besoin en lecture.
const (
	PermContents = "Contents : Read-only"
	PermPRs      = "Pull requests : Read-only"
)

// Access est ce que le jeton peut faire sur un dépôt.
type Access struct {
	Repo

	// Missing : les droits qui manquent au jeton sur ce dépôt (PermContents, PermPRs).
	Missing []string
}

// Access vérifie qu'un dépôt est lisible avec ce jeton, et dit quels droits lui manquent.
// Un dépôt invisible (404) donne une erreur qui dit comment l'ouvrir au jeton.
func (c *Client) Access(ctx context.Context, owner, repo string) (Access, error) {
	var a Access
	if err := c.do(ctx, "GET", repoPath(owner, repo), nil, &a.Repo); err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
			return a, &APIError{Status: ae.Status, Message: fmt.Sprintf(
				"%s/%s introuvable avec ce jeton : vérifiez le nom, ou ajoutez le dépôt à « Repository access » du jeton (jeton classique : portée « repo » pour un dépôt privé)",
				owner, repo)}
		}
		return a, err
	}
	probes := []struct{ path, perm string }{
		{repoPath(owner, repo) + "/commits?per_page=1", PermContents},
		{repoPath(owner, repo) + "/pulls?per_page=1&state=all", PermPRs},
	}
	for _, p := range probes {
		err := c.do(ctx, "GET", p.path, nil, nil)
		var ae *APIError
		switch {
		case err == nil:
		case errors.As(err, &ae) && ae.Status == http.StatusConflict:
			// dépôt vide : rien à lire, mais l'accès est là
		case errors.As(err, &ae) && !ae.RateLimited && (ae.Status == http.StatusForbidden || ae.Status == http.StatusNotFound || ae.NotAccessible):
			a.Missing = append(a.Missing, p.perm)
		default:
			return a, err
		}
	}
	return a, nil
}

// MissingMessage dit en une phrase les droits qui manquent au jeton sur un dépôt.
func MissingMessage(full string, missing []string) string {
	return fmt.Sprintf("le jeton lit %s mais n'a pas « %s » : ajoutez ce droit au jeton (Developer settings, Fine-grained tokens, Permissions)",
		full, strings.Join(missing, " » ni « "))
}

// Noms GitHub : un propriétaire (lettres, chiffres, tirets) et un dépôt (plus « . » et « _ »).
var (
	ownerName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`)
	repoName  = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// Slug lit « organisation/nom » dans une adresse GitHub (https, ssh ou « organisation/nom »).
// Un chemin local (« /srv/gitops », « ./infra ») n'en est pas un.
func Slug(s string) (owner, repo string, ok bool) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, ".") || strings.HasPrefix(s, "~") {
		return "", "", false
	}
	if rest, found := strings.CutPrefix(s, "git@github.com:"); found {
		s = rest
	} else if u, err := url.Parse(s); err == nil && u.Host != "" {
		if !strings.EqualFold(u.Host, "github.com") && !strings.EqualFold(u.Host, "www.github.com") {
			return "", "", false
		}
		s = strings.TrimPrefix(u.Path, "/")
	}
	s = strings.TrimSuffix(strings.TrimSuffix(s, "/"), ".git")
	owner, repo, found := strings.Cut(s, "/")
	if !found || !ownerName.MatchString(owner) || !repoName.MatchString(repo) || strings.Contains(repo, "..") || repo == "." {
		return "", "", false
	}
	return owner, repo, true
}

// ReadRights : les droits du jeton en lecture, tels que GitHub les nomme (jeton « fine-grained »).
var ReadRights = []string{"Contents : Read-only", "Pull requests : Read-only"}

// ReadTokenLink ouvre la création d'un jeton « fine-grained » pré-rempli : son nom, sa
// description et ses deux droits en lecture. Il reste à choisir les dépôts.
const ReadTokenLink = //nolint:gosec // G101 : une adresse de page, pas un secret
"https://github.com/settings/personal-access-tokens/new?name=Argonis&description=Lecture+des+d%C3%A9p%C3%B4ts+d%27infrastructure&contents=read&pull_requests=read"
