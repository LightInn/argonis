package coolify

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakeDeploy : le faux Coolify du redéploiement, d'après les réponses de sa documentation. Le
// jeton « deploy » est le seul à pouvoir déployer ; « lecture » est connu mais sans la
// permission (403).
func fakeDeploy(t *testing.T, seen *[]string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*seen = append(*seen, r.Method+" "+r.URL.RequestURI())
		w.Header().Set("Content-Type", "application/json")
		switch r.Header.Get("Authorization") {
		case "Bearer deploy":
		case "Bearer lecture":
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"message":"Missing required permissions: deploy"}`)
			return
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"message":"Unauthenticated."}`)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/deploy" && r.URL.Query().Get("uuid") == "app123":
			_, _ = io.WriteString(w, `{"deployments":[{"message":"Application blog deployment queued.","resource_uuid":"app123","deployment_uuid":"dep1"}]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/deploy":
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"Resource not found."}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/deployments/dep1":
			_, _ = io.WriteString(w, `{"deployment_uuid":"dep1","status":"in_progress"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"Resource not found."}`)
		}
	}))
}

func TestDeploy(t *testing.T) {
	ctx := context.Background()
	var seen []string
	srv := fakeDeploy(t, &seen)
	defer srv.Close()
	c := NewClient(srv.URL, "deploy")

	d, err := c.Deploy(ctx, "app123", false)
	if err != nil || d.UUID != "dep1" || !strings.Contains(d.Message, "queued") {
		t.Fatalf("déploiement : %+v %v", d, err)
	}
	if _, err := c.Deploy(ctx, "app123", true); err != nil {
		t.Fatal(err)
	}
	if want := []string{"POST /api/v1/deploy?uuid=app123", "POST /api/v1/deploy?force=true&uuid=app123"}; strings.Join(seen, "|") != strings.Join(want, "|") {
		t.Errorf("requêtes : %q, attendu %q", seen, want)
	}

	if s, err := c.DeploymentStatus(ctx, "dep1"); err != nil || s != "in_progress" {
		t.Errorf("état : %q %v", s, err)
	}
	if _, err := c.DeploymentStatus(ctx, "inconnu"); !errors.Is(err, ErrNoStatus) {
		t.Errorf("déploiement inconnu : %v", err)
	}

	_, err = c.Deploy(ctx, "disparue", false)
	var he *HTTPError
	if !errors.As(err, &he) || he.Status != http.StatusNotFound || !strings.Contains(err.Error(), "introuvable") {
		t.Errorf("ressource disparue : %v", err)
	}
	if _, err := NewClient(srv.URL, "lecture").Deploy(ctx, "app123", false); err == nil || !strings.Contains(err.Error(), "permission « deploy »") || !strings.Contains(err.Error(), "Missing required permissions") {
		t.Errorf("jeton de lecture : %v", err)
	}
	_, err = NewClient(srv.URL, "faux-jeton-123").Deploy(ctx, "app123", false)
	if err == nil || !strings.Contains(err.Error(), "refusé") || strings.Contains(err.Error(), "faux-jeton-123") {
		t.Errorf("jeton inconnu : %v", err)
	}
	if _, err := NewClient("http://127.0.0.1:1", "deploy").Deploy(ctx, "app123", false); err == nil || !strings.Contains(err.Error(), "injoignable") {
		t.Errorf("Coolify arrêté : %v", err)
	}
}

func TestEnded(t *testing.T) {
	for status, want := range map[string][2]bool{
		"finished": {true, true}, "failed": {true, false}, "cancelled-by-user": {true, false},
		"queued": {false, false}, "in_progress": {false, false}, "": {false, false},
	} {
		if ended, ok := Ended(status); ended != want[0] || ok != want[1] {
			t.Errorf("Ended(%q) = %v, %v", status, ended, ok)
		}
	}
}
