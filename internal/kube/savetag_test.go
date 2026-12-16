package kube

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

const absentDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// testRegistry démarre un registre en mémoire (enveloppé par wrap si non nil) et
// renvoie son hôte (127.0.0.1:port, atteint en http par go-containerregistry).
func testRegistry(t *testing.T, wrap func(http.Handler) http.Handler) string {
	t.Helper()
	var h http.Handler = registry.New()
	if wrap != nil {
		h = wrap(h)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func pushTag(t *testing.T, ref string) {
	t.Helper()
	img, err := random.Image(64, 1)
	if err != nil {
		t.Fatal(err)
	}
	tag, err := name.NewTag(ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(tag, img, remote.WithAuth(authn.Anonymous)); err != nil {
		t.Fatal(err)
	}
}

func pushTagAuth(t *testing.T, ref, user, pw string) {
	t.Helper()
	img, err := random.Image(64, 1)
	if err != nil {
		t.Fatal(err)
	}
	tag, err := name.NewTag(ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(tag, img, remote.WithAuth(&authn.Basic{Username: user, Password: pw})); err != nil {
		t.Fatal(err)
	}
}

func clientWith(p pull) *Client {
	return &Client{Arch: "amd64", pulls: map[string]pull{"sha256:gone": p}, secret: map[string]authn.Keychain{}}
}

func TestTagRefOf(t *testing.T) {
	cases := map[string]string{
		"harbor.x/calebasse/api:debug-glibc": "harbor.x/calebasse/api:debug-glibc",
		"nginx:1.31-alpine":                  "nginx:1.31-alpine",
		"excalidraw/excalidraw@sha256:abc":   "",
		"localhost:5000/app":                 "", // pas de tag : « :5000 » est un port
		"harbor.x/a/b:1@sha256:abc":          "",
	}
	for in, want := range cases {
		if got := tagRefOf(in); got != want {
			t.Errorf("tagRefOf(%q) = %q, attendu %q", in, got, want)
		}
	}
}

func TestSaveImageFallsBackToTag(t *testing.T) {
	host := testRegistry(t, nil)
	pushTag(t, host+"/app:debug")
	c := clientWith(pull{ref: host + "/app@" + absentDigest, tagRef: host + "/app:debug"})
	path, err := c.SaveImage(context.Background(), "sha256:gone", t.TempDir())
	if err != nil {
		t.Fatalf("le repli sur le tag devait réussir : %v", err)
	}
	if st, err := os.Stat(path); err != nil || st.Size() == 0 {
		t.Fatalf("archive absente ou vide : %v", err)
	}
}

func TestSaveImageNoFallbackOnAuthError(t *testing.T) {
	var tagCalls atomic.Int32
	host := testRegistry(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/manifests/") {
				if strings.HasSuffix(r.URL.Path, "/manifests/debug") {
					tagCalls.Add(1)
				}
				http.Error(w, `{"errors":[{"code":"UNAUTHORIZED","message":"no"}]}`, http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	c := clientWith(pull{ref: host + "/app@" + absentDigest, tagRef: host + "/app:debug"})
	_, err := c.SaveImage(context.Background(), "sha256:gone", t.TempDir())
	if err == nil {
		t.Fatal("une erreur d'authentification doit remonter")
	}
	if errors.Is(err, ErrImageMissing) {
		t.Fatalf("un 401 n'est pas « image absente » : %v", err)
	}
	if tagCalls.Load() != 0 {
		t.Fatalf("le tag ne doit pas être demandé après un 401 (%d appels)", tagCalls.Load())
	}
}

func TestSaveImageMissingEverywhere(t *testing.T) {
	host := testRegistry(t, nil)
	c := clientWith(pull{ref: host + "/app@" + absentDigest, tagRef: host + "/app:debug"})
	_, err := c.SaveImage(context.Background(), "sha256:gone", t.TempDir())
	if !errors.Is(err, ErrImageMissing) {
		t.Fatalf("attendu ErrImageMissing, obtenu %v", err)
	}
}

func TestSaveImageDigestOnlyImage(t *testing.T) {
	host := testRegistry(t, nil)
	c := clientWith(pull{ref: host + "/app@" + absentDigest}) // pas de tag
	_, err := c.SaveImage(context.Background(), "sha256:gone", t.TempDir())
	if !errors.Is(err, ErrImageMissing) {
		t.Fatalf("attendu ErrImageMissing, obtenu %v", err)
	}
}

// registries.yaml du nœud (celui que containerd utilise) passe avant les identifiants appris
// sur d'autres pods, et le choix parmi ces derniers ne dépend pas de l'ordre d'une map.
func TestKeychainOrder(t *testing.T) {
	learned.add("dev/robot-calebasse", secretKeychain{"harbor.x": {Username: "robot-calebasse", Password: "a"}})
	learned.add("dev/robot-aaa", secretKeychain{"harbor.x": {Username: "robot-aaa", Password: "b"}})
	t.Cleanup(func() {
		learned.mu.Lock()
		delete(learned.m, "dev/robot-calebasse")
		delete(learned.m, "dev/robot-aaa")
		learned.mu.Unlock()
	})
	reg, _ := name.NewRegistry("harbor.x")
	user := func(c *Client) string {
		a, err := c.keychain(context.Background(), pull{}).Resolve(reg)
		if err != nil {
			t.Fatal(err)
		}
		cfg, _ := a.Authorization()
		return cfg.Username
	}
	c := clientWith(pull{})
	c.RegistriesFiles = []string{filepath.Join(t.TempDir(), "absent.yaml")}
	for i := 0; i < 30; i++ {
		if got := user(c); got != "robot-aaa" {
			t.Fatalf("tour %d : learned doit être déterministe (clé triée) : %q", i, got)
		}
	}
	c.Registries = secretKeychain{"harbor.x": {Username: "noeud", Password: "c"}}
	if got := user(c); got != "noeud" {
		t.Fatalf("le registries.yaml du nœud doit passer avant learned : %q", got)
	}
}
