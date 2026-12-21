package incus

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // imposé par le protocole websocket (RFC 6455), sans rôle de sécurité
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
)

// Le côté client d'un websocket d'Incus, réduit à ce qu'exec demande (RFC 6455) : lire des
// messages binaires (un flux de sortie), reconnaître la « barrière » d'Incus (un message texte :
// fin du flux), écrire un message texte ou une fermeture. Sans dépendance : un websocket se
// réduit ici à quelques octets d'en-tête.

const (
	wsCont   = 0x0
	wsText   = 0x1
	wsBinary = 0x2
	wsClose  = 0x8
	wsPing   = 0x9
	wsPong   = 0xa
)

// wsGUID : la constante du protocole qui sert à vérifier la réponse du serveur.
const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

var errWSFrame = errors.New("incus websocket : trame invalide")

type wsConn struct {
	rw   io.ReadWriteCloser
	br   *bufio.Reader
	mu   sync.Mutex // écritures
	left int64      // octets restants de la trame de données en cours
	eof  bool
}

func wsAccept(key string) string {
	h := sha1.Sum([]byte(key + wsGUID)) //nolint:gosec // voir l'import
	return base64.StdEncoding.EncodeToString(h[:])
}

// dialWS ouvre le websocket d'une opération (exec : un par flux, plus celui de contrôle).
func (c *Client) dialWS(ctx context.Context, op, secret string) (*wsConn, error) {
	var k [16]byte
	if _, err := rand.Read(k[:]); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(k[:])
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://incus/1.0/operations/"+url.PathEscape(op)+"/websocket?"+url.Values{"secret": {secret}}.Encode(), http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", key)
	// Le transport, pas le client : avec un délai, le client enveloppe le corps, qui n'est plus
	// le flux bidirectionnel du 101 ; l'échéance est celle de ctx.
	resp, err := c.http.Transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	rw, ok := resp.Body.(io.ReadWriteCloser)
	if resp.StatusCode != http.StatusSwitchingProtocols || !ok || resp.Header.Get("Sec-WebSocket-Accept") != wsAccept(key) {
		resp.Body.Close()
		return nil, fmt.Errorf("incus websocket : HTTP %d", resp.StatusCode)
	}
	return &wsConn{rw: rw, br: bufio.NewReader(rw)}, nil
}

// header lit l'en-tête d'une trame du serveur (jamais masquée) : son code et sa longueur.
func (w *wsConn) header() (byte, int64, error) {
	var h [2]byte
	if _, err := io.ReadFull(w.br, h[:]); err != nil {
		return 0, 0, err
	}
	op, n := h[0]&0x0f, int64(h[1]&0x7f)
	if h[1]&0x80 != 0 {
		return 0, 0, errWSFrame
	}
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(w.br, b[:]); err != nil {
			return 0, 0, err
		}
		n = int64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(w.br, b[:]); err != nil {
			return 0, 0, err
		}
		u := binary.BigEndian.Uint64(b[:])
		if u > 1<<40 {
			return 0, 0, errWSFrame
		}
		n = int64(u)
	}
	if op >= wsClose && n > 125 {
		return 0, 0, errWSFrame
	}
	return op, n, nil
}

// Read rend le contenu des messages binaires, à la suite ; io.EOF à la barrière d'Incus (un
// message texte) ou à la fermeture. Les ping et pong sont sautés.
func (w *wsConn) Read(p []byte) (int, error) {
	for w.left == 0 {
		if w.eof {
			return 0, io.EOF
		}
		op, n, err := w.header()
		if err != nil {
			return 0, err
		}
		switch op {
		case wsBinary, wsCont:
			w.left = n
		case wsText, wsClose:
			w.eof = true
		case wsPing, wsPong: // au plus 125 octets (header)
			if _, err := w.br.Discard(int(n)); err != nil {
				return 0, err
			}
		default: // codes réservés
			return 0, errWSFrame
		}
	}
	if int64(len(p)) > w.left {
		p = p[:w.left]
	}
	k, err := w.br.Read(p)
	w.left -= int64(k)
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return k, err
}

// write envoie une trame entière, masquée comme le veut le protocole côté client.
func (w *wsConn) write(op byte, payload []byte) error {
	frame := make([]byte, 0, 14+len(payload))
	frame = append(frame, 0x80|op)
	switch n := len(payload); {
	case n < 126:
		frame = append(frame, 0x80|byte(n))
	case n <= 0xffff:
		frame = append(frame, 0x80|126)
		frame = binary.BigEndian.AppendUint16(frame, uint16(n))
	default:
		frame = append(frame, 0x80|127)
		frame = binary.BigEndian.AppendUint64(frame, uint64(n))
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	frame = append(frame, mask[:]...)
	for i, b := range payload {
		frame = append(frame, b^mask[i%4])
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err := w.rw.Write(frame)
	return err
}
