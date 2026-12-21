package coolify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// coolifyRoutes sont les réponses du faux Coolify, par chemin.
var coolifyRoutes = map[string]string{
	"/api/v1/applications": `[{"id":7,"uuid":"app123","name":"blog","fqdn":"https://blog.example.org","status":"running:healthy",
				"environment_id":3,"git_repository":"LightInn/blog","git_branch":"main","git_commit_sha":"HEAD"}]`,
	"/api/v1/services":                 `[{"id":2,"uuid":"svc456","name":"umami","environment_id":3}]`,
	"/api/v1/databases":                `[{"id":4,"uuid":"db789","name":"postgres","status":"running:healthy","environment_id":99}]`,
	"/api/v1/projects":                 `[{"uuid":"p1","name":"Perso"}]`,
	"/api/v1/projects/p1/environments": `[{"id":3,"name":"production"}]`,
	"/api/v1/databases/db789/backups": `[{"uuid":"b1","enabled":true,"executions":[
		{"status":"success","created_at":"2026-12-10T02:00:00.000000Z","finished_at":"2026-12-10T02:01:30.000000Z"},
		{"status":"failed","created_at":"2026-12-12T02:00:00.000000Z","finished_at":null},
		{"status":"success","created_at":"2026-12-11 02:00:00","finished_at":null}]},
		{"uuid":"b2","enabled":0,"executions":[]}]`,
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
	// Sauvegardes : une planifiée active sur deux, la dernière réussie est la plus récente des
	// réussites (l'échec du 12 ne compte pas) ; une application n'en a pas.
	if b := res[2].Backup; b == nil || b.Scheduled != 1 || b.Runs != 3 || b.NoRuns || !b.LastSuccess.Equal(time.Date(2026, 12, 11, 2, 0, 0, 0, time.UTC)) {
		t.Errorf("sauvegardes de la base : %+v", b)
	}
	if res[0].Backup != nil {
		t.Errorf("une application n'a pas de sauvegarde lue : %+v", res[0].Backup)
	}

	if _, err := NewClient(srv.URL, "mauvais").Resources(context.Background()); err == nil {
		t.Error("un jeton refusé doit renvoyer une erreur")
	}

	saved := coolifyRoutes["/api/v1/databases/db789/backups"]

	// Planification rendue sans ses exécutions (clé absente) : dernière réussite inconnue, pas
	// « jamais réussie ». Liste vide : aucune exécution encore.
	coolifyRoutes["/api/v1/databases/db789/backups"] = `[{"uuid":"b1","enabled":true},{"uuid":"b2","enabled":true,"executions":[]}]`
	res, err = NewClient(srv.URL, "secret").Resources(context.Background())
	if b := res[2].Backup; err != nil || b == nil || !b.NoRuns || b.Runs != 0 || b.Scheduled != 2 {
		t.Errorf("exécutions absentes : %+v, %v", b, err)
	}
	coolifyRoutes["/api/v1/databases/db789/backups"] = `[{"uuid":"b2","enabled":true,"executions":[]}]`
	res, err = NewClient(srv.URL, "secret").Resources(context.Background())
	if b := res[2].Backup; err != nil || b == nil || b.NoRuns || b.Runs != 0 || b.Scheduled != 1 {
		t.Errorf("exécutions vides : %+v, %v", b, err)
	}

	// Coolify plus ancien, sans la route des sauvegardes : rien n'est dit (nil), pas « aucune ».
	delete(coolifyRoutes, "/api/v1/databases/db789/backups")
	defer func() { coolifyRoutes["/api/v1/databases/db789/backups"] = saved }()
	res, err = NewClient(srv.URL, "secret").Resources(context.Background())
	if err != nil || res[2].Backup != nil {
		t.Errorf("sans route : %+v, %v", res[2].Backup, err)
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
