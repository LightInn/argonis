package link

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

// Client est le côté secondaire du lien.
type Client struct {
	BaseURL string // ex. https://vps1.example.org:8485
	Node    string
	Key     ed25519.PrivateKey
	HTTP    *http.Client

	// PrimaryVersion est la version annoncée par le principal à la dernière réponse.
	PrimaryVersion string
}

// NewClient prépare un client qui n'accepte que le certificat épinglé.
func NewClient(baseURL, pin, node string, key ed25519.PrivateKey) *Client {
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Node:    node,
		Key:     key,
		HTTP: &http.Client{
			Timeout:   10 * time.Minute,
			Transport: &http.Transport{TLSClientConfig: ClientTLS(pin), Proxy: http.ProxyFromEnvironment, ForceAttemptHTTP2: true},
		},
	}
}

// Join enregistre cette machine auprès du principal.
func (c *Client) Join(ctx context.Context, secret, version string) error {
	b, _ := json.Marshal(JoinRequest{Name: c.Node, PublicKey: PublicKeyString(c.Key), Secret: secret, Version: version})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/join", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return c.do(req, nil)
}

// Missing demande au principal quelles images il n'a pas encore.
func (c *Client) Missing(ctx context.Context, ids []string) ([]string, error) {
	b, _ := json.Marshal(MissingRequest{ImageIDs: ids})
	var resp MissingResponse
	if err := c.signed(ctx, "/v1/images/missing", b, false, &resp); err != nil {
		return nil, err
	}
	return resp.Missing, nil
}

// Send envoie l'inventaire, compressé.
func (c *Client) Send(ctx context.Context, r report.Report) error {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(zw).Encode(r); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	var resp ReportResponse
	if err := c.signed(ctx, "/v1/report", buf.Bytes(), true, &resp); err != nil {
		return err
	}
	c.PrimaryVersion = resp.PrimaryVersion
	return nil
}

func (c *Client) signed(ctx context.Context, path string, body []byte, gz bool, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	ts := time.Now().Unix()
	req.Header.Set("Content-Type", "application/json")
	if gz {
		req.Header.Set("Content-Encoding", "gzip")
	}
	req.Header.Set(HeaderNode, c.Node)
	req.Header.Set(HeaderTime, strconv.FormatInt(ts, 10))
	req.Header.Set(HeaderSignature, Sign(c.Key, http.MethodPost, path, c.Node, ts, body))
	return c.do(req, out)
}

func (c *Client) do(req *http.Request, out any) error {
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("principal injoignable: %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			return fmt.Errorf("principal: %s (HTTP %d)", e.Error, resp.StatusCode)
		}
		return fmt.Errorf("principal: HTTP %d", resp.StatusCode)
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}
