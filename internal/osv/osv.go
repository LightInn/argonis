// Package osv interroge l'API OSV.dev et extrait, pour un paquet donné,
// la sévérité et la version corrigée d'une faille.
package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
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
		HTTPClient: &http.Client{Timeout: 60 * time.Second},
		UserAgent:  "argonis",
	}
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

// QueryBatch renvoie, pour chaque paquet (même index), les failles qui le touchent.
// Les réponses paginées sont suivies jusqu'au bout.
func (c *Client) QueryBatch(ctx context.Context, pkgs []Package) ([][]Ref, error) {
	out := make([][]Ref, len(pkgs))
	type pending struct {
		idx   int
		token string
	}
	var queue []pending
	for i := range pkgs {
		queue = append(queue, pending{idx: i})
	}
	for len(queue) > 0 {
		n := min(batchSize, len(queue))
		chunk := queue[:n]
		queue = queue[n:]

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
		var resp batchResponse
		if err := c.post(ctx, "/v1/querybatch", body, &resp); err != nil {
			return nil, err
		}
		if len(resp.Results) != len(chunk) {
			return nil, fmt.Errorf("osv querybatch: %d résultats pour %d requêtes", len(resp.Results), len(chunk))
		}
		for i, r := range resp.Results {
			idx := chunk[i].idx
			for _, v := range r.Vulns {
				out[idx] = append(out[idx], Ref{ID: v.ID, Modified: v.Modified})
			}
			if r.NextPageToken != "" {
				queue = append(queue, pending{idx: idx, token: r.NextPageToken})
			}
		}
	}
	return out, nil
}

// GetVuln renvoie la fiche complète d'une faille et son JSON brut.
func (c *Client) GetVuln(ctx context.Context, id string) (*osvschema.Vulnerability, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/v1/vulns/"+url.PathEscape(id), nil)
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
		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("osv %s: HTTP %d", req.URL.Path, resp.StatusCode)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("osv %s: HTTP %d", req.URL.Path, resp.StatusCode)
		}
		return raw, nil
	}
	return nil, lastErr
}
