package kube

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeRegistries(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "registries.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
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
	c.RegistriesFiles = []string{writeRegistries(t, "configs:\n  \""+host+"\":\n    auth:\n      username: robot\n      password: pw\n")}
	if _, err := c.SaveImage(context.Background(), "sha256:gone", t.TempDir()); err != nil {
		t.Fatalf("avec registries.yaml : %v", err)
	}
}

func TestSaveImageUnauthorizedMessage(t *testing.T) {
	host := testRegistry(t, func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			http.Error(w, `{"errors":[{"code":"UNAUTHORIZED","message":"no"}]}`, http.StatusUnauthorized)
		})
	})
	c := clientWith(pull{ref: host + "/app@" + absentDigest})
	c.RegistriesFiles = []string{writeRegistries(t, "configs:\n  \""+host+"\":\n    auth:\n      username: robot\n      password: s3cret-pw\n")}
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
