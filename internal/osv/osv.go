// Package osv interroge l'API OSV.dev et extrait, pour un paquet donné,
// la sévérité et la version corrigée d'une faille.
package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ossf/osv-schema/bindings/go/osvschema"
	"google.golang.org/protobuf/encoding/protojson"
)

// DefaultBaseURL est l'adresse publique de l'API OSV.
const DefaultBaseURL = "https://api.osv.dev"

// batchSize est la limite de requêtes par appel querybatch fixée par OSV.
const batchSize = 1000

// Package identifie un paquet tel qu'OSV l'attend.
type Package struct {
	Ecosystem string
	Name      string
	Version   string
}

// Ref est une faille renvoyée par querybatch : identifiant et date de modification.
type Ref struct {
	ID       string
	Modified time.Time
}

// Client parle à l'API OSV.
type Client struct {
	BaseURL    string
	HTTPClient *http.Client
	UserAgent  string
}

// NewClient renvoie un client prêt à l'emploi.
func NewClient(baseURL string) *Client {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	return &Client{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		HTTPClient: &http.Client{Timeout: 60 * time.Second, Transport: transport()},
		UserAgent:  "argonis",
	}
}

// transport garde assez de connexions ouvertes pour les téléchargements en parallèle.
func transport() http.RoundTripper {
	def, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return http.DefaultTransport
	}
	t := def.Clone()
	t.MaxIdleConns = 64
	t.MaxIdleConnsPerHost = 32
	return t
}

type batchQuery struct {
	Package   *queryPackage `json:"package"`
	Version   string        `json:"version"`
	PageToken string        `json:"page_token,omitempty"`
}

type queryPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type batchResponse struct {
	Results []struct {
		Vulns []struct {
			ID       string    `json:"id"`
			Modified time.Time `json:"modified"`
		} `json:"vulns"`
		NextPageToken string `json:"next_page_token"`
	} `json:"results"`
}

// batchParallel est le nombre d'appels querybatch menés en même temps.
const batchParallel = 4

// QueryBatch renvoie, pour chaque paquet (même index), les failles qui le touchent.
// Les réponses paginées sont suivies jusqu'au bout ; les lots partent en parallèle.
func (c *Client) QueryBatch(ctx context.Context, pkgs []Package) ([][]Ref, error) {
	out := make([][]Ref, len(pkgs))
	queue := make([]pendingQuery, 0, len(pkgs))
	for i := range pkgs {
		queue = append(queue, pendingQuery{idx: i})
	}
	for len(queue) > 0 {
		// Un tour : toute la file, découpée en lots traités par batchParallel appels.
		chunks := chunked(queue, batchSize)
		resps, err := c.sendChunks(ctx, pkgs, chunks)
		if err != nil {
			return nil, err
		}
		queue = nil
		for ci, chunk := range chunks {
			next, err := collect(out, chunk, resps[ci])
			if err != nil {
				return nil, err
			}
			queue = append(queue, next...)
		}
	}
	return out, nil
}

// collect range les failles d'une réponse sous leurs paquets et rend les pages suivantes à demander.
func collect(out [][]Ref, chunk []pendingQuery, resp batchResponse) ([]pendingQuery, error) {
	if len(resp.Results) != len(chunk) {
		return nil, fmt.Errorf("osv querybatch: %d résultats pour %d requêtes", len(resp.Results), len(chunk))
	}
	var next []pendingQuery
	for i, r := range resp.Results {
		idx := chunk[i].idx
		for _, v := range r.Vulns {
			out[idx] = append(out[idx], Ref{ID: v.ID, Modified: v.Modified})
		}
		if r.NextPageToken != "" {
			next = append(next, pendingQuery{idx: idx, token: r.NextPageToken})
		}
	}
	return next, nil
}

// pendingQuery est une requête à envoyer : un paquet (par son index) et la page voulue.
type pendingQuery struct {
	idx   int
	token string
}

// chunked découpe la file en lots d'au plus n requêtes.
func chunked(queue []pendingQuery, n int) [][]pendingQuery {
	var chunks [][]pendingQuery
	for rest := queue; len(rest) > 0; {
		k := min(n, len(rest))
		chunks = append(chunks, rest[:k])
		rest = rest[k:]
	}
	return chunks
}

// sendChunks envoie les lots, batchParallel à la fois, et rend leurs réponses dans l'ordre.
func (c *Client) sendChunks(ctx context.Context, pkgs []Package, chunks [][]pendingQuery) ([]batchResponse, error) {
	resps := make([]batchResponse, len(chunks))
	errs := make([]error, len(chunks))
	sem := make(chan struct{}, batchParallel)
	var wg sync.WaitGroup
	for ci, chunk := range chunks {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			body := struct {
				Queries []batchQuery `json:"queries"`
			}{}
			for _, p := range chunk {
				pk := pkgs[p.idx]
				body.Queries = append(body.Queries, batchQuery{
					Package:   &queryPackage{Name: pk.Name, Ecosystem: pk.Ecosystem},
					Version:   pk.Version,
					PageToken: p.token,
				})
			}
			errs[ci] = c.post(ctx, "/v1/querybatch", body, &resps[ci])
		}()
	}
	wg.Wait()
	return resps, errors.Join(errs...)
}

// GetVuln renvoie la fiche complète d'une faille et son JSON brut.
func (c *Client) GetVuln(ctx context.Context, id string) (*osvschema.Vulnerability, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/v1/vulns/"+url.PathEscape(id), http.NoBody)
	if err != nil {
		return nil, nil, err
	}
	raw, err := c.do(req)
	if err != nil {
		return nil, nil, err
	}
	v, err := ParseVuln(raw)
	return v, raw, err
}

// ParseVuln décode une fiche OSV au format JSON.
func ParseVuln(raw []byte) (*osvschema.Vulnerability, error) {
	v := &osvschema.Vulnerability{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(raw, v); err != nil {
		return nil, fmt.Errorf("osv: fiche illisible: %w", err)
	}
	return v, nil
}

func (c *Client) post(ctx context.Context, path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	raw, err := c.do(req)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

// do exécute la requête avec quelques nouvelles tentatives sur les erreurs 429 et 5xx.
func (c *Client) do(req *http.Request) ([]byte, error) {
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	var lastErr error
	for attempt := range 4 {
		if attempt > 0 {
			select {
			case <-req.Context().Done():
				return nil, req.Context().Err()
			case <-time.After(time.Duration(attempt*attempt) * time.Second):
			}
			if req.GetBody != nil {
				req.Body, _ = req.GetBody()
			}
		}
		raw, retry, err := c.once(req)
		if !retry {
			return raw, err
		}
		lastErr = err
	}
	return nil, lastErr
}

// once envoie la requête une fois ; retry dit si l'échec vaut une nouvelle tentative
// (réseau, 429, 5xx).
func (c *Client) once(req *http.Request) (raw []byte, retry bool, err error) {
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, true, err
	}
	raw, err = io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	resp.Body.Close()
	switch {
	case err != nil:
		return nil, true, err
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return nil, true, fmt.Errorf("osv %s: HTTP %d", req.URL.Path, resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return nil, false, fmt.Errorf("osv %s: HTTP %d", req.URL.Path, resp.StatusCode)
	}
	return raw, false, nil
}
