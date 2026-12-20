package link

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store/storetest"
)

// slowBody transmet le corps par kilo-octet, comme un lien montant lent.
type slowBody struct{ r io.ReadCloser }

func (s slowBody) Read(p []byte) (int, error) {
	time.Sleep(5 * time.Millisecond)
	if len(p) > 1024 {
		p = p[:1024]
	}
	return s.r.Read(p)
}
func (s slowBody) Close() error { return s.r.Close() }

// slowRT ralentit l'envoi des corps de requête.
type slowRT struct{ rt http.RoundTripper }

func (s slowRT) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Body = slowBody{r.Body}
	return s.rt.RoundTrip(r)
}

// Un lien montant trop lent pour l'échéance de lecture est dit tel quel au secondaire, et
// non comme un inventaire trop gros.
func TestSlowUplinkErrorSaysSo(t *testing.T) {
	st := storetest.Open(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	secret, _, _ := st.CreateJoinToken(t.Context(), time.Hour)
	if err := st.JoinNode(t.Context(), secret, "vps1", PublicKeyString(priv), "test"); err != nil {
		t.Fatal(err)
	}
	srv := &Server{Store: st, ReportRead: 200 * time.Millisecond}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	c := &Client{BaseURL: ts.URL, Node: "vps1", Key: priv, HTTP: &http.Client{Transport: slowRT{http.DefaultTransport}}}
	err := c.signed(t.Context(), "/v1/report", make([]byte, 2<<20), false, nil)
	var he *HTTPError
	if !errors.As(err, &he) || he.Code != http.StatusRequestTimeout || !strings.Contains(err.Error(), "trop lentement") {
		t.Fatalf("erreur vue par le secondaire : %v", err)
	}
}
