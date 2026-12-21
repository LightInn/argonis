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

// execWait : le plus long qu'une commande lancée dans une instance est attendue ; au-delà,
// elle est tuée.
const execWait = 30 * time.Second

// execStderr : ce qui est gardé de la sortie d'erreur, pour en dire la cause.
const execStderr = 4 << 10

// execKill : SIGKILL, par le websocket de contrôle.
var execKill = []byte(`{"command":"signal","signal":9}`)

// ExecOutput lance cmd dans l'instance, sans shell ni terminal, et rend sa sortie standard,
// d'au plus limit octets. Pour une machine virtuelle, la commande passe par son agent.
//
// La sortie arrive par les websockets de l'opération et n'est lue que jusqu'à limit : rien n'est
// écrit sur l'hôte (le mode « record-output » d'Incus copie toute la sortie sur son disque, sans
// borne, et un invité compromis le remplirait). Au-delà de limit (ErrTooLarge) ou de execWait, la
// commande reçoit SIGKILL et les websockets sont fermés. Une sortie d'erreur « No such file » avec
// un code non nul rend ErrNotFound.
func (c *Client) ExecOutput(ctx context.Context, in Instance, cmd []string, limit int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, execWait)
	defer cancel()
	id, fds, err := c.execStart(ctx, in, cmd)
	if err != nil {
		return nil, err
	}
	conns, err := c.execDial(ctx, id, fds)
	closeAll := func() {
		for _, w := range conns {
			_ = w.rw.Close()
		}
	}
	defer closeAll()
	if err != nil {
		return nil, err
	}
	ctl, stdin, stdout, stderr := conns[0], conns[1], conns[2], conns[3]
	kill := func() {
		_ = ctl.write(wsText, execKill)
		_ = ctl.write(wsClose, []byte{0x03, 0xe8}) // 1000 : fermeture normale ; Incus tue aussi à la fermeture
	}
	// Échéance : la commande est tuée, et les lectures en cours s'arrêtent.
	stop := context.AfterFunc(ctx, func() { kill(); closeAll() })
	defer stop()
	_ = stdin.write(wsText, nil) // barrière : rien sur l'entrée standard
	out, msg, err := execRead(ctx, stdout, stderr, limit)
	if err != nil {
		kill()
		return nil, err
	}
	ret, err := c.execReturn(ctx, id)
	if err != nil {
		kill()
		return nil, execErr(ctx, err)
	}
	if ret != 0 {
		if bytes.Contains(msg, []byte("No such file")) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("incus exec : code %d : %s", ret, strings.TrimSpace(string(msg)))
	}
	return out, nil
}

// execDial ouvre les websockets de l'opération, le contrôle d'abord : connecté avant le
// lancement, lui seul peut tuer la commande. En cas d'échec, ceux déjà ouverts sont rendus.
func (c *Client) execDial(ctx context.Context, id string, fds map[string]string) ([]*wsConn, error) {
	var conns []*wsConn
	for _, fd := range []string{"control", "0", "1", "2"} {
		w, err := c.dialWS(ctx, id, fds[fd])
		if err != nil {
			return conns, fmt.Errorf("incus exec : websocket %s : %w", fd, err)
		}
		conns = append(conns, w)
	}
	return conns, nil
}

// execRead lit la sortie jusqu'à limit (ErrTooLarge au-delà), puis le début de la sortie d'erreur.
func execRead(ctx context.Context, stdout, stderr io.Reader, limit int64) (out, msg []byte, err error) {
	errc := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(io.LimitReader(stderr, execStderr))
		errc <- b
	}()
	out, err = io.ReadAll(io.LimitReader(stdout, limit+1))
	switch {
	case int64(len(out)) > limit:
		return nil, nil, ErrTooLarge
	case err != nil:
		return nil, nil, execErr(ctx, err)
	}
	select {
	case msg = <-errc:
		return out, msg, nil
	case <-ctx.Done():
		return nil, nil, execErr(ctx, ctx.Err())
	}
}

func execErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return fmt.Errorf("incus exec : commande tuée après %s", execWait)
	}
	return fmt.Errorf("incus exec : %w", err)
}

// execStart crée l'opération, en attente de ses websockets : rien n'est lancé avant qu'ils
// soient tous ouverts. Elle rend son identifiant et le secret de chaque websocket.
func (c *Client) execStart(ctx context.Context, in Instance, cmd []string) (string, map[string]string, error) {
	body, err := json.Marshal(map[string]any{
		"command": cmd, "interactive": false, "wait-for-websocket": true, "record-output": false, "environment": map[string]string{},
	})
	if err != nil {
		return "", nil, err
	}
	var op struct {
		Metadata struct {
			ID       string `json:"id"`
			Metadata struct {
				FDs map[string]string `json:"fds"`
			} `json:"metadata"`
		} `json:"metadata"`
	}
	if err := c.send(ctx, http.MethodPost, "/1.0/instances/"+url.PathEscape(in.Name)+"/exec", projectQuery(in), body, &op); err != nil {
		return "", nil, fmt.Errorf("incus exec : %w", err)
	}
	id, fds := op.Metadata.ID, op.Metadata.Metadata.FDs
	if id == "" || strings.ContainsAny(id, "/?#") || fds["control"] == "" || fds["0"] == "" || fds["1"] == "" || fds["2"] == "" {
		return "", nil, fmt.Errorf("incus exec : opération %q inattendue", id)
	}
	return id, fds, nil
}

// execReturn attend la fin de la commande et rend son code de sortie.
func (c *Client) execReturn(ctx context.Context, id string) (int, error) {
	var env struct {
		Metadata struct {
			Status   string `json:"status"`
			Err      string `json:"err"`
			Metadata struct {
				Return int `json:"return"`
			} `json:"metadata"`
		} `json:"metadata"`
	}
	if err := c.get(ctx, "/1.0/operations/"+url.PathEscape(id)+"/wait", url.Values{"timeout": {strconv.Itoa(int(execWait.Seconds()))}}, &env); err != nil {
		return 0, err
	}
	if env.Metadata.Status != "Success" {
		return 0, fmt.Errorf("%s %s", env.Metadata.Status, env.Metadata.Err)
	}
	return env.Metadata.Metadata.Return, nil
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
