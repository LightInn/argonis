package link

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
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
	b, _ := json.Marshal(JoinRequest{Name: c.Node, PublicKey: PublicKeyString(c.Key), Secret: secret, Version: version}) //nolint:gosec // G117 : le secret d'enregistrement est fait pour être envoyé au principal, en TLS épinglé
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

// ReportError signale au principal l'échec d'un tour. Un principal antérieur à ce point
// d'entrée répond 404 : ce n'est pas une erreur.
func (c *Client) ReportError(ctx context.Context, version string, failure error) error {
	b, _ := json.Marshal(StatusRequest{Error: failure.Error(), Version: version})
	err := c.signed(ctx, "/v1/status", b, false, nil)
	var he *HTTPError
	if errors.As(err, &he) && he.Code == http.StatusNotFound {
		return nil
	}
	return err
}

// ErrNoIntrusion : le principal, plus ancien, ne reçoit pas le contrôle d'intrusion des secondaires.
var ErrNoIntrusion = errors.New("le principal ne reçoit pas le contrôle d'intrusion des secondaires (version ancienne)")

// SendIntrusion envoie un passage du contrôle d'intrusion de cette machine, compressé.
func (c *Client) SendIntrusion(ctx context.Context, r report.Intrusion) error {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(zw).Encode(r); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	err := c.signed(ctx, "/v1/intrusion", buf.Bytes(), true, nil)
	var he *HTTPError
	if errors.As(err, &he) && he.Code == http.StatusNotFound {
		return ErrNoIntrusion
	}
	return err
}

// ErrNoTasks : le principal, plus ancien, ne sait pas piloter ses secondaires.
var ErrNoTasks = errors.New("le principal ne pilote pas ses secondaires (version ancienne)")

// Poll vient chercher la prochaine tâche demandée par le principal (nil : rien à faire).
func (c *Client) Poll(ctx context.Context, version string) (*Task, error) {
	b, _ := json.Marshal(TasksRequest{Version: version})
	var resp TasksResponse
	err := c.signed(ctx, "/v1/tasks", b, false, &resp)
	var he *HTTPError
	if errors.As(err, &he) && he.Code == http.StatusNotFound {
		return nil, ErrNoTasks
	}
	if err != nil {
		return nil, err
	}
	if resp.PrimaryVersion != "" {
		c.PrimaryVersion = resp.PrimaryVersion
	}
	return resp.Task, nil
}

// Done rapporte l'issue d'une tâche.
func (c *Client) Done(ctx context.Context, id int64, ok bool, msg string) error {
	b, _ := json.Marshal(TaskDoneRequest{ID: id, OK: ok, Message: msg})
	return c.signed(ctx, "/v1/tasks/done", b, false, nil)
}

// Healthz vérifie que le principal répond, avec le bon certificat.
func (c *Client) Healthz(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/healthz", http.NoBody)
	if err != nil {
		return err
	}
	return c.do(req, nil)
}

// HTTPError est une réponse refusée par le principal.
type HTTPError struct {
	Code int
	Msg  string
}

func (e *HTTPError) Error() string {
	if e.Msg != "" {
		return fmt.Sprintf("principal: %s (HTTP %d)", e.Msg, e.Code)
	}
	return fmt.Sprintf("principal: HTTP %d", e.Code)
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
		_ = json.Unmarshal(b, &e)
		return &HTTPError{Code: resp.StatusCode, Msg: e.Error}
	}
	if out != nil && req.URL.Path != "/healthz" {
		return json.Unmarshal(b, out)
	}
	return nil
}
