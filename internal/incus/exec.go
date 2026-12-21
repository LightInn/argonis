package incus

import (
	"bytes"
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

// execWait : le plus long qu'une commande lancée dans une instance est attendue.
const execWait = 30 * time.Second

// ExecOutput lance cmd dans l'instance, sans shell ni terminal, et rend sa sortie standard,
// d'au plus limit octets (ErrTooLarge au-delà). Incus enregistre la sortie dans des fichiers de
// journal de l'instance : ils sont lus puis supprimés. Une sortie d'erreur « No such file » avec
// un code non nul rend ErrNotFound. Pour une machine virtuelle, la commande passe par son agent.
func (c *Client) ExecOutput(ctx context.Context, in Instance, cmd []string, limit int64) ([]byte, error) {
	q := projectQuery(in)
	body, err := json.Marshal(map[string]any{
		"command": cmd, "record-output": true, "interactive": false, "wait-for-websocket": false, "environment": map[string]string{},
	})
	if err != nil {
		return nil, err
	}
	var op struct {
		Operation string `json:"operation"`
	}
	if err := c.send(ctx, http.MethodPost, "/1.0/instances/"+url.PathEscape(in.Name)+"/exec", q, body, &op); err != nil {
		return nil, fmt.Errorf("incus exec : %w", err)
	}
	id := strings.TrimPrefix(op.Operation, "/1.0/operations/")
	if id == "" || strings.Contains(id, "/") {
		return nil, fmt.Errorf("incus exec : opération %q inattendue", op.Operation)
	}
	var env struct {
		Metadata struct {
			Status   string `json:"status"`
			Err      string `json:"err"`
			Metadata struct {
				Return int               `json:"return"`
				Output map[string]string `json:"output"`
			} `json:"metadata"`
		} `json:"metadata"`
	}
	wq := projectQuery(in)
	wq.Set("timeout", strconv.Itoa(int(execWait.Seconds())))
	if err := c.get(ctx, "/1.0/operations/"+url.PathEscape(id)+"/wait", wq, &env); err != nil {
		return nil, fmt.Errorf("incus exec : %w", err)
	}
	done := env.Metadata
	stdout, stderr := done.Metadata.Output["1"], done.Metadata.Output["2"]
	defer c.dropLog(context.WithoutCancel(ctx), in, stdout)
	defer c.dropLog(context.WithoutCancel(ctx), in, stderr)
	if done.Status != "Success" {
		return nil, fmt.Errorf("incus exec : %s %s", done.Status, done.Err)
	}
	if done.Metadata.Return != 0 {
		msg, _ := c.readLog(ctx, in, stderr, 512)
		if bytes.Contains(msg, []byte("No such file")) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("incus exec : code %d : %s", done.Metadata.Return, strings.TrimSpace(string(msg)))
	}
	return c.readLog(ctx, in, stdout, limit)
}

// instanceLog : un fichier de journal de l'instance que rend une opération (« /1.0/instances/<nom>/logs/… »).
func instanceLog(in Instance, p string) bool {
	return strings.HasPrefix(p, "/1.0/instances/"+url.PathEscape(in.Name)+"/logs/") && !strings.Contains(p, "..") && !strings.ContainsAny(p, "?#")
}

func (c *Client) readLog(ctx context.Context, in Instance, p string, limit int64) ([]byte, error) {
	if !instanceLog(in, p) {
		return nil, fmt.Errorf("incus exec : sortie %q inattendue", p)
	}
	resp, err := c.do(ctx, http.MethodGet, p, projectQuery(in), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, ErrTooLarge
	}
	return b, nil
}

// dropLog supprime un fichier de sortie : rien ne doit s'accumuler dans les journaux de l'instance.
func (c *Client) dropLog(ctx context.Context, in Instance, p string) {
	if !instanceLog(in, p) {
		return
	}
	if resp, err := c.do(ctx, http.MethodDelete, p, projectQuery(in), nil); err == nil {
		resp.Body.Close()
	}
}

// send envoie un corps JSON et lit la réponse dans out.
func (c *Client) send(ctx context.Context, method, endpoint string, q url.Values, body []byte, out any) error {
	resp, err := c.do(ctx, method, endpoint, q, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// do envoie une requête ; une réponse autre que 2xx est une erreur (ErrNotFound pour 404).
func (c *Client) do(ctx context.Context, method, endpoint string, q url.Values, body []byte) (*http.Response, error) {
	var rd io.Reader = http.NoBody
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://incus"+endpoint+"?"+q.Encode(), rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		return nil, ErrNotFound
	}
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		resp.Body.Close()
		return nil, fmt.Errorf("%s %s : HTTP %d : %s", method, endpoint, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return resp, nil
}

// projectQuery : la requête qui désigne le projet de l'instance.
func projectQuery(in Instance) url.Values {
	p := in.Project
	if p == "" {
		p = DefaultProject
	}
	return url.Values{"project": {p}}
}
