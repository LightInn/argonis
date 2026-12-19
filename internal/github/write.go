package github

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Écriture : de quoi ouvrir une PR sans cloner (branche, commit d'un fichier, PR) par l'API REST.
// Garde-fou : on n'écrit que sur une branche « argonis/… », jamais sur la branche principale.

// BranchPrefix : toute branche créée par Argonis commence ainsi.
const BranchPrefix = "argonis/"

func checkBranch(b string) error {
	if !strings.HasPrefix(b, BranchPrefix) || len(b) == len(BranchPrefix) || strings.Contains(b, "..") || strings.ContainsAny(b, " ~^:?*[\\") {
		return fmt.Errorf("branche %q refusée : Argonis n'écrit que sur une branche « %s… »", b, BranchPrefix)
	}
	return nil
}

func repoPath(owner, repo string) string {
	return "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo)
}

func filePath(p string) string {
	segs := strings.Split(strings.Trim(p, "/"), "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

// writeErr remplace un refus d'accès (403, ou 404 que GitHub renvoie à un jeton sans droit) par une
// explication des permissions à donner au jeton d'écriture.
func writeErr(err error, owner, repo string) error {
	var ae *APIError
	if !errors.As(err, &ae) || ae.RateLimited || (ae.Status != 403 && ae.Status != 404 && !ae.NotAccessible) {
		return err
	}
	return &APIError{Status: ae.Status, NotAccessible: true, Message: fmt.Sprintf(
		"GitHub refuse l'écriture sur %s/%s (%d) : le jeton d'écriture doit avoir accès à ce dépôt avec « Contents : Read and write » "+
			"et « Pull requests : Read and write » (Developer settings, Fine-grained tokens, Repository access), ou le dépôt n'existe pas",
		owner, repo, ae.Status)}
}

// DefaultBranch rend la branche principale du dépôt.
func (c *Client) DefaultBranch(ctx context.Context, owner, repo string) (string, error) {
	var r struct {
		Branch string `json:"default_branch"`
	}
	if err := c.do(ctx, "GET", repoPath(owner, repo), nil, &r); err != nil {
		return "", err
	}
	if r.Branch == "" {
		return "", errors.New("GitHub n'a pas donné la branche principale du dépôt")
	}
	return r.Branch, nil
}

// BranchSHA rend le commit en tête d'une branche ; ok vaut false si elle n'existe pas.
func (c *Client) BranchSHA(ctx context.Context, owner, repo, branch string) (sha string, ok bool, err error) {
	var r struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	err = c.do(ctx, "GET", repoPath(owner, repo)+"/git/ref/heads/"+filePath(branch), nil, &r)
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == 404 {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return r.Object.SHA, true, nil
}

// FileAt lit un fichier à une branche : son contenu et l'identifiant du blob (à rendre pour le modifier).
func (c *Client) FileAt(ctx context.Context, owner, repo, path, ref string) ([]byte, string, error) {
	var r struct {
		SHA, Encoding, Content string
	}
	p := repoPath(owner, repo) + "/contents/" + filePath(path) + "?ref=" + url.QueryEscape(ref)
	if err := c.do(ctx, "GET", p, nil, &r); err != nil {
		return nil, "", err
	}
	if r.Encoding != "base64" {
		return nil, "", fmt.Errorf("%s : fichier trop gros ou illisible par l'API GitHub", path)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(r.Content, "\n", ""))
	if err != nil {
		return nil, "", fmt.Errorf("%s : contenu illisible : %w", path, err)
	}
	return raw, r.SHA, nil
}

func (c *Client) send(ctx context.Context, method, path string, payload, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return c.do(ctx, method, path, body, out)
}

// CreateBranch crée une branche « argonis/… » au commit donné.
func (c *Client) CreateBranch(ctx context.Context, owner, repo, branch, fromSHA string) error {
	if err := checkBranch(branch); err != nil {
		return err
	}
	var out json.RawMessage
	err := c.send(ctx, "POST", repoPath(owner, repo)+"/git/refs", map[string]string{"ref": "refs/heads/" + branch, "sha": fromSHA}, &out)
	return writeErr(err, owner, repo)
}

// CommitFile remplace un fichier sur une branche « argonis/… » par un commit.
func (c *Client) CommitFile(ctx context.Context, owner, repo, branch, path string, content []byte, blobSHA, message string) error {
	if err := checkBranch(branch); err != nil {
		return err
	}
	var out json.RawMessage
	err := c.send(ctx, "PUT", repoPath(owner, repo)+"/contents/"+filePath(path), map[string]string{
		"message": message, "content": base64.StdEncoding.EncodeToString(content), "sha": blobSHA, "branch": branch,
	}, &out)
	return writeErr(err, owner, repo)
}

// OpenPR ouvre la demande de fusion d'une branche « argonis/… » (jamais en brouillon, jamais fusionnée).
func (c *Client) OpenPR(ctx context.Context, owner, repo, head, base, title, body string) (PR, error) {
	if err := checkBranch(head); err != nil {
		return PR{}, err
	}
	var r struct {
		Number int    `json:"number"`
		URL    string `json:"html_url"`
		Title  string `json:"title"`
	}
	err := c.send(ctx, "POST", repoPath(owner, repo)+"/pulls", map[string]any{"title": title, "head": head, "base": base, "body": body}, &r)
	if err != nil {
		return PR{}, writeErr(err, owner, repo)
	}
	return PR{Number: r.Number, URL: r.URL, Title: r.Title, Branch: head}, nil
}
