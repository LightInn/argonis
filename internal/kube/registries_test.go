package kube

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
)

func writeRegistries(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "registries.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func resolve(t *testing.T, kc authn.Keychain, registry string) authn.AuthConfig {
	t.Helper()
	reg, err := name.NewRegistry(registry)
	if err != nil {
		t.Fatal(err)
	}
	a, err := kc.Resolve(reg)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := a.Authorization()
	if err != nil {
		t.Fatal(err)
	}
	return *cfg
}

func TestRegistriesKeychain(t *testing.T) {
	p := writeRegistries(t, `
mirrors:
  harbor.x:
    endpoint: ["https://harbor.x"]
configs:
  "harbor.x":
    auth:
      username: robot$argonis
      password: s3cret
  "autre.y":
    auth:
      auth: dTpw
  "sansauth.z":
    tls:
      insecure_skip_verify: true
`)
	kc := RegistriesKeychain(p)
	if got := resolve(t, kc, "harbor.x"); got.Username != "robot$argonis" || got.Password != "s3cret" {
		t.Errorf("harbor.x : %+v", got)
	}
	if got := resolve(t, kc, "autre.y"); got.Username != "u" || got.Password != "p" {
		t.Errorf("autre.y (auth base64) : %+v", got)
	}
	for _, h := range []string{"inconnu.z", "sansauth.z"} {
		if got := resolve(t, kc, h); got.Username != "" || got.Password != "" {
			t.Errorf("%s doit rester anonyme : %+v", h, got)
		}
	}
}

func TestRegistriesKeychainMissingOrBroken(t *testing.T) {
	for _, p := range []string{filepath.Join(t.TempDir(), "absent.yaml"), writeRegistries(t, "configs: [pas, un, dictionnaire"), writeRegistries(t, "")} {
		if got := resolve(t, RegistriesKeychain(p), "harbor.x"); got.Username != "" {
			t.Errorf("%s : doit rester anonyme, obtenu %+v", p, got)
		}
	}
}

func basicWall(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := r.BasicAuth(); !ok {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			http.Error(w, `{"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}`, http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func TestSaveImageUsesRegistriesFile(t *testing.T) {
	host := testRegistry(t, basicWall)
	// Le registre refuse l'anonyme : l'image est poussée en passant le mur avec des identifiants.
	pushTagAuth(t, host+"/app:v1", "robot", "pw")
	p := pull{ref: host + "/app:v1"}

	c := clientWith(p)
	if _, err := c.SaveImage(context.Background(), "sha256:gone", t.TempDir()); err == nil {
		t.Fatal("sans identifiant, le registre doit refuser")
	}

	c = clientWith(p)
	c.RegistriesFile = writeRegistries(t, "configs:\n  \""+host+"\":\n    auth:\n      username: robot\n      password: pw\n")
	if _, err := c.SaveImage(context.Background(), "sha256:gone", t.TempDir()); err != nil {
		t.Fatalf("avec registries.yaml : %v", err)
	}
}

func TestSaveImageUnauthorizedMessage(t *testing.T) {
	host := testRegistry(t, func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			http.Error(w, `{"errors":[{"code":"UNAUTHORIZED","message":"no"}]}`, http.StatusUnauthorized)
		})
	})
	c := clientWith(pull{ref: host + "/app@" + absentDigest})
	c.RegistriesFile = writeRegistries(t, "configs:\n  \""+host+"\":\n    auth:\n      username: robot\n      password: s3cret-pw\n")
	_, err := c.SaveImage(context.Background(), "sha256:gone", t.TempDir())
	if err == nil {
		t.Fatal("erreur attendue")
	}
	msg := err.Error()
	if !strings.Contains(msg, "refus d'accès") || !strings.Contains(msg, host) {
		t.Errorf("message à préciser : %q", msg)
	}
	if strings.Contains(msg, "s3cret-pw") {
		t.Errorf("le mot de passe ne doit jamais apparaître : %q", msg)
	}
}
