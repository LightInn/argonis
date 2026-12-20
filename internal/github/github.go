// Package github : le peu de GitHub dont Argonis a besoin en lecture seule (dépôts d'une
// organisation, demandes de fusion de Renovate et leurs fichiers). Le jeton passe par
// l'en-tête Authorization et n'apparaît jamais dans une erreur.
package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// MergedKeep : combien de temps une PR fusionnée reste connue (le temps que Flux déploie).
const MergedKeep = 48 * time.Hour

// Client parle à l'API GitHub. Base vide : https://api.github.com.
type Client struct {
	Base, Token string
	HTTP        *http.Client
	noCI        atomic.Bool // le jeton n'a pas la permission « Commit statuses » : on ne demande plus l'état du CI
}

// PR est une demande de fusion.
type PR struct {
	Number                  int
	Title, URL, Branch      string
	Author                  string
	Draft, Merged, Conflict bool
	CI                      string // success, failure, pending ou ""
	UpdatedAt, MergedAt     time.Time
}

// FileChange est un fichier modifié par une PR, avec son patch (absent des gros fichiers).
type FileChange struct {
	PR          int
	File, Patch string
}

// APIError est une réponse d'erreur de GitHub, sans le jeton.
type APIError struct {
	Status      int
	Message     string
	RateLimited bool
	Reset       time.Time
	// NotAccessible : GitHub refuse un champ ou un dépôt à ce jeton (« Resource not accessible »).
	NotAccessible bool
}

func (e *APIError) Error() string { return e.Message }

func (c *Client) base() string {
	if c.Base != "" {
		return strings.TrimRight(c.Base, "/")
	}
	return "https://api.github.com"
}

func (c *Client) redact(s string) string {
	if c.Token != "" {
		s = strings.ReplaceAll(s, c.Token, "***")
	}
	return s
}

func (c *Client) do(ctx context.Context, method, path string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.base()+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "argonis")
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	cl := c.HTTP
	if cl == nil {
		cl = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := cl.Do(req)
	if err != nil {
		return fmt.Errorf("GitHub injoignable : %s", c.redact(err.Error()))
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode >= 300 {
		return c.apiError(resp, raw)
	}
	if out == nil { // sonde : seul le code de réponse compte
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("réponse GitHub illisible : %w", err)
	}
	return nil
}

func (c *Client) apiError(resp *http.Response, raw []byte) error {
	e := &APIError{Status: resp.StatusCode}
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		e.Message = "jeton refusé par GitHub (401) : absent, expiré ou révoqué — créez-en un nouveau (" + ReadTokenLink + ")"
	case resp.StatusCode == http.StatusForbidden && resp.Header.Get("X-RateLimit-Remaining") == "0":
		e.RateLimited = true
		if n, err := strconv.ParseInt(resp.Header.Get("X-RateLimit-Reset"), 10, 64); err == nil {
			e.Reset = time.Unix(n, 0)
		}
		e.Message = "limite de débit GitHub atteinte"
		if !e.Reset.IsZero() {
			e.Message += ", reprise à " + e.Reset.Format("15:04")
		}
	case resp.StatusCode == http.StatusNotFound:
		e.Message = "dépôt introuvable ou jeton sans accès (404) : vérifiez son nom, ou ajoutez-le au « Repository access » du jeton"
	case resp.StatusCode == http.StatusForbidden && strings.Contains(string(raw), "not accessible"):
		e.NotAccessible = true
		e.Message = "GitHub : accès refusé au jeton (403) : il lui faut " + strings.Join(ReadRights, " et ")
	default:
		var m struct {
			Message string `json:"message"`
			Errors  []struct {
				Message string `json:"message"`
			} `json:"errors"`
		}
		_ = json.Unmarshal(raw, &m)
		e.Message = fmt.Sprintf("GitHub : erreur %d", resp.StatusCode)
		if m.Message != "" {
			e.Message += " : " + c.redact(m.Message)
		}
		if len(m.Errors) > 0 && m.Errors[0].Message != "" {
			e.Message += " (" + c.redact(m.Errors[0].Message) + ")"
		}
	}
	return e
}

// OrgRepos liste les dépôts non archivés d'une organisation (« org/nom »).
func (c *Client) OrgRepos(ctx context.Context, org string) ([]string, error) {
	var out []string
	for page := 1; page <= 10; page++ {
		var rs []struct {
			FullName string `json:"full_name"`
			Archived bool   `json:"archived"`
		}
		path := fmt.Sprintf("/orgs/%s/repos?per_page=100&page=%d", url.PathEscape(org), page)
		if err := c.do(ctx, "GET", path, nil, &rs); err != nil {
			return nil, err
		}
		for _, r := range rs {
			if !r.Archived {
				out = append(out, r.FullName)
			}
		}
		if len(rs) < 100 {
			break
		}
	}
	return out, nil
}

const (
	prQueryHead = `query($o:String!,$r:String!,$s:[PullRequestState!]!,$a:String,$n:Int!){repository(owner:$o,name:$r){pullRequests(states:$s,first:$n,after:$a,orderBy:{field:UPDATED_AT,direction:DESC}){pageInfo{hasNextPage endCursor} nodes{number title url headRefName isDraft merged mergedAt updatedAt mergeable author{login}`
	prQueryCI   = ` commits(last:1){nodes{commit{statusCheckRollup{state}}}}`
	prQueryTail = `}}}}`
)

type prNode struct {
	Number    int       `json:"number"`
	Title     string    `json:"title"`
	URL       string    `json:"url"`
	Branch    string    `json:"headRefName"`
	IsDraft   bool      `json:"isDraft"`
	Merged    bool      `json:"merged"`
	MergedAt  time.Time `json:"mergedAt"`
	UpdatedAt time.Time `json:"updatedAt"`
	Mergeable string    `json:"mergeable"`
	Author    *struct{ Login string }
	Commits   struct {
		Nodes []struct {
			Commit struct {
				Rollup *struct{ State string } `json:"statusCheckRollup"`
			}
		}
	}
}

// PRs rend les PR ouvertes (toutes, par pages : une PR peu touchée ne sort jamais d'une fenêtre
// noyée de PR fusionnées) et celles fusionnées depuis moins de MergedKeep. Deux familles de
// requêtes de liste par dépôt, bornées.
func (c *Client) PRs(ctx context.Context, owner, repo string) ([]PR, error) {
	var out []PR
	seen := map[int]bool{}
	for _, q := range []prListing{{"OPEN", 100, 10}, {"MERGED", 30, 1}} {
		nodes, err := c.prNodes(ctx, owner, repo, q)
		if err != nil {
			return nil, err
		}
		for _, n := range nodes {
			if seen[n.Number] || (n.Merged && time.Since(n.MergedAt) > MergedKeep) {
				continue
			}
			seen[n.Number] = true
			out = append(out, c.prOf(n))
		}
	}
	return out, nil
}

// prListing est une famille de requêtes de liste : un état, la taille d'une page, le nombre
// de pages au plus.
type prListing struct {
	state    string
	n, pages int
}

// prNodes lit les pages d'une famille, jusqu'à la dernière ou à la borne.
func (c *Client) prNodes(ctx context.Context, owner, repo string, q prListing) ([]prNode, error) {
	var all []prNode
	var after any
	for range q.pages {
		nodes, next, err := c.prPage(ctx, owner, repo, q.state, q.n, after)
		if err != nil {
			return nil, err
		}
		all = append(all, nodes...)
		if next == "" {
			break
		}
		after = next
	}
	return all, nil
}

// prPage lit une page de PR avec l'état du CI ; si le jeton n'a pas le droit de le lire (GitHub répond
// « Resource not accessible » sur ce seul champ), on relit sans, et on ne le redemande plus.
func (c *Client) prPage(ctx context.Context, owner, repo, state string, n int, after any) ([]prNode, string, error) {
	if !c.noCI.Load() {
		nodes, next, err := c.prPageQuery(ctx, prQueryHead+prQueryCI+prQueryTail, owner, repo, state, n, after)
		var ae *APIError
		if err == nil || !errors.As(err, &ae) || !ae.NotAccessible {
			return nodes, next, err
		}
		c.noCI.Store(true)
	}
	return c.prPageQuery(ctx, prQueryHead+prQueryTail, owner, repo, state, n, after)
}

func (c *Client) prPageQuery(ctx context.Context, query, owner, repo, state string, n int, after any) ([]prNode, string, error) {
	vars := map[string]any{"o": owner, "r": repo, "s": []string{state}, "n": n}
	if after != nil {
		vars["a"] = after
	}
	body, err := json.Marshal(map[string]any{"query": query, "variables": vars})
	if err != nil {
		return nil, "", err
	}
	var resp struct {
		Data struct {
			Repository *struct {
				PullRequests struct {
					PageInfo struct {
						HasNextPage bool   `json:"hasNextPage"`
						EndCursor   string `json:"endCursor"`
					} `json:"pageInfo"`
					Nodes []prNode `json:"nodes"`
				}
			}
		}
		Errors []struct{ Message string }
	}
	if err := c.do(ctx, "POST", "/graphql", body, &resp); err != nil {
		return nil, "", err
	}
	if len(resp.Errors) > 0 {
		msg := c.redact(resp.Errors[0].Message)
		if strings.Contains(msg, "Resource not accessible") {
			// Un jeton à portée limitée lit un dépôt public sans y avoir droit aux PR.
			msg += fmt.Sprintf(" : le jeton n'a pas accès aux PR de %s/%s. Dans GitHub (Developer settings, Fine-grained tokens), "+
				"ajoutez ce dépôt à « Repository access » (propriétaire du jeton : l'organisation %s) et donnez « Pull requests : Read-only »", owner, repo, owner)
		}
		return nil, "", &APIError{Message: "GitHub : " + msg, NotAccessible: strings.Contains(msg, "Resource not accessible")}
	}
	if resp.Data.Repository == nil {
		return nil, "", &APIError{Status: 404, Message: "dépôt introuvable ou jeton sans accès (404)"}
	}
	pr := resp.Data.Repository.PullRequests
	next := ""
	if pr.PageInfo.HasNextPage {
		next = pr.PageInfo.EndCursor
	}
	return pr.Nodes, next, nil
}

func (*Client) prOf(n prNode) PR {
	p := PR{
		Number: n.Number, Title: n.Title, URL: n.URL, Branch: n.Branch, Draft: n.IsDraft, Merged: n.Merged,
		Conflict: n.Mergeable == "CONFLICTING", UpdatedAt: n.UpdatedAt, MergedAt: n.MergedAt,
	}
	if n.Author != nil {
		p.Author = n.Author.Login
	}
	if len(n.Commits.Nodes) > 0 && n.Commits.Nodes[0].Commit.Rollup != nil {
		p.CI = strings.ToLower(n.Commits.Nodes[0].Commit.Rollup.State)
		switch p.CI {
		case "error", "failure":
			p.CI = "failure"
		case "expected", "pending":
			p.CI = "pending"
		}
	}
	return p
}

// PRFiles liste les fichiers d'une PR (et leur patch).
func (c *Client) PRFiles(ctx context.Context, owner, repo string, n int) ([]FileChange, error) {
	var out []FileChange
	for page := 1; page <= 30; page++ {
		var fs []struct {
			Filename string `json:"filename"`
			Patch    string `json:"patch"`
		}
		path := fmt.Sprintf("/repos/%s/%s/pulls/%d/files?per_page=100&page=%d", url.PathEscape(owner), url.PathEscape(repo), n, page)
		if err := c.do(ctx, "GET", path, nil, &fs); err != nil {
			return nil, err
		}
		for _, f := range fs {
			out = append(out, FileChange{PR: n, File: f.Filename, Patch: f.Patch})
		}
		if len(fs) < 100 {
			break
		}
	}
	return out, nil
}

// Check vérifie que le dépôt est lisible avec ce jeton.
func (c *Client) Check(ctx context.Context, owner, repo string) (string, error) {
	var r struct {
		FullName string `json:"full_name"`
		Branch   string `json:"default_branch"`
	}
	if err := c.do(ctx, "GET", fmt.Sprintf("/repos/%s/%s", url.PathEscape(owner), url.PathEscape(repo)), nil, &r); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s lisible (branche %s)", r.FullName, r.Branch), nil
}
