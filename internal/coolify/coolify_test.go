package coolify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// coolifyRoutes sont les réponses du faux Coolify, par chemin.
var coolifyRoutes = map[string]string{
	"/api/v1/applications": `[{"id":7,"uuid":"app123","name":"blog","fqdn":"https://blog.example.org","status":"running:healthy",
				"environment_id":3,"git_repository":"LightInn/blog","git_branch":"main","git_commit_sha":"HEAD"}]`,
	"/api/v1/services":                 `[{"id":2,"uuid":"svc456","name":"umami","environment_id":3}]`,
	"/api/v1/databases":                `[{"id":4,"uuid":"db789","name":"postgres","status":"running:healthy","environment_id":99}]`,
	"/api/v1/projects":                 `[{"uuid":"p1","name":"Perso"}]`,
	"/api/v1/projects/p1/environments": `[{"id":3,"name":"production"}]`,
}

func fakeCoolify(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer secret" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	body, ok := coolifyRoutes[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, body)
}

func TestResources(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(fakeCoolify))
	defer srv.Close()

	res, err := NewClient(srv.URL+"/", "secret").Resources(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 3 {
		t.Fatalf("got %d ressources", len(res))
	}
	if res[0].Kind != "application" || res[0].Project != "Perso / production" || res[0].GitRepository != "LightInn/blog" {
		t.Errorf("application: %+v", res[0])
	}
	if res[1].Kind != "service" || res[2].Kind != "database" || res[2].Project != "" {
		t.Errorf("services/bases: %+v", res[1:])
	}

	if _, err := NewClient(srv.URL, "mauvais").Resources(context.Background()); err == nil {
		t.Error("un jeton refusé doit renvoyer une erreur")
	}
}

func TestMatch(t *testing.T) {
	rs := []Resource{
		{ID: 7, UUID: "app123", Name: "blog", Kind: "application"},
		{ID: 2, UUID: "svc456", Name: "umami", Kind: "service"},
		{ID: 4, UUID: "db789", Name: "postgres", Kind: "database"},
	}
	cases := []struct {
		container string
		labels    map[string]string
		want      string
	}{
		{"app123-104512345678", nil, "blog"},
		{"umami-svc456", nil, "umami"},
		{"db789", nil, "postgres"},
		{"renamed", map[string]string{"coolify.applicationId": "7"}, "blog"},
		{"nginx", nil, ""},
	}
	for _, c := range cases {
		r, ok := Match(c.container, c.labels, rs)
		if r.Name != c.want || ok != (c.want != "") {
			t.Errorf("%s: got %q", c.container, r.Name)
		}
	}
	if !IsPlatform("coolify-proxy") || !IsPlatform("coolify") || IsPlatform("coolifyish") {
		t.Error("IsPlatform")
	}
}
