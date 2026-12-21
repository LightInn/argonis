package forge

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakeGitLab : un GitLab dont le jeton a les droits donnés.
func fakeGitLab(t *testing.T, scopes, expires string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("PRIVATE-TOKEN") != "glpat-bon" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.URL.Path == "/api/v4/personal_access_tokens/self":
			_, _ = w.Write([]byte(`{"active":true,"revoked":false,"expires_at":"` + expires + `","scopes":[` + scopes + `]}`))
		case r.URL.Path == "/api/v4/projects":
			_, _ = w.Write([]byte(`[{"path_with_namespace":"infra/sous/k8s","default_branch":"main","visibility":"private","http_url_to_repo":"https://gitlab.exemple.fr/infra/sous/k8s.git"}]`))
		case r.URL.RawPath == "/api/v4/groups/infra/projects" || r.URL.Path == "/api/v4/groups/infra/projects":
			if r.URL.Query().Get("include_subgroups") != "true" {
				t.Error("les sous-groupes d'un groupe GitLab sont lus")
			}
			_, _ = w.Write([]byte(`[{"path_with_namespace":"infra/sous/k8s","default_branch":"main","visibility":"private","http_url_to_repo":"https://gitlab.exemple.fr/infra/sous/k8s.git"},{"path_with_namespace":"infra/vieux","archived":true}]`))
		case r.URL.Path == "/api/v4/users/moi/projects":
			_, _ = w.Write([]byte(`[{"path_with_namespace":"moi/infra","default_branch":"main","http_url_to_repo":"https://gitlab.exemple.fr/moi/infra.git"}]`))
		case r.URL.RawPath == "/api/v4/projects/infra%2Fsous%2Fk8s":
			_, _ = w.Write([]byte(`{"path_with_namespace":"infra/sous/k8s","default_branch":"main","visibility":"private","http_url_to_repo":"https://gitlab.exemple.fr/infra/sous/k8s.git"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestGitLabListsAndChecks(t *testing.T) {
	ctx := context.Background()
	srv := fakeGitLab(t, `"read_api","read_repository"`, "2099-01-01")
	c := &Client{Kind: GitLab, Base: srv.URL, Token: "glpat-bon"}
	rs, err := c.Repos(ctx)
	if err != nil || len(rs) != 1 || rs[0].FullName != "infra/sous/k8s" || !rs[0].Private || rs[0].CloneURL == "" {
		t.Fatalf("%+v %v", rs, err)
	}
	if r, err := c.Check(ctx, "infra/sous/k8s.git"); err != nil || r.Branch != "main" {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := c.Check(ctx, "infra/absent"); err == nil || !strings.Contains(err.Error(), "dépôt infra/absent introuvable") {
		t.Errorf("dépôt introuvable : %v", err)
	}
	// Un groupe entier : sous-groupes compris, archivés écartés.
	if rs, err := c.GroupRepos(ctx, "infra"); err != nil || len(rs) != 1 || rs[0].FullName != "infra/sous/k8s" {
		t.Errorf("groupe : %+v %v", rs, err)
	}
	if rs, err := c.GroupRepos(ctx, "moi"); err != nil || len(rs) != 1 || rs[0].FullName != "moi/infra" {
		t.Errorf("compte : %+v %v", rs, err)
	}
	if _, err := c.GroupRepos(ctx, "absent"); err == nil || !strings.Contains(err.Error(), "absent introuvable sur GitLab") {
		t.Errorf("groupe introuvable : %v", err)
	}
}

// Une organisation Forgejo entière, ou à défaut un compte.
func TestForgejoGroupRepos(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/orgs/infra/repos":
			_, _ = w.Write([]byte(`[{"full_name":"infra/deploy","default_branch":"main","private":true,"clone_url":"https://codeberg.org/infra/deploy.git"},{"full_name":"infra/vieux","archived":true}]`))
		case "/api/v1/users/moi/repos":
			_, _ = w.Write([]byte(`[{"full_name":"moi/infra","default_branch":"main","clone_url":"https://codeberg.org/moi/infra.git"}]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := &Client{Kind: Forgejo, Base: srv.URL, Token: "bon"}
	if rs, err := c.GroupRepos(context.Background(), "infra"); err != nil || len(rs) != 1 || rs[0].FullName != "infra/deploy" {
		t.Errorf("organisation : %+v %v", rs, err)
	}
	if rs, err := c.GroupRepos(context.Background(), "moi"); err != nil || len(rs) != 1 || rs[0].FullName != "moi/infra" {
		t.Errorf("compte : %+v %v", rs, err)
	}
	if _, err := c.GroupRepos(context.Background(), "personne"); err == nil || !strings.Contains(err.Error(), "personne introuvable sur Forgejo") {
		t.Errorf("introuvable : %v", err)
	}
}

// Chaque erreur dit quoi corriger, sans jamais citer le jeton.
func TestErrorsSayWhatToFix(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		scopes, expires, token, want string
	}{
		"jeton faux":     {`"read_api","read_repository"`, "2099-01-01", "glpat-faux", "jeton refusé par GitLab"},
		"jeton expiré":   {`"read_api","read_repository"`, "2020-01-01", "glpat-bon", "jeton expiré ou révoqué"},
		"droit manquant": {`"read_api"`, "2099-01-01", "glpat-bon", "droit manquant au jeton : read_repository"},
	} {
		srv := fakeGitLab(t, c.scopes, c.expires)
		cl := &Client{Kind: GitLab, Base: srv.URL, Token: c.token}
		_, err := cl.Repos(ctx)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s : %v", name, err)
			continue
		}
		if strings.Contains(err.Error(), c.token) {
			t.Errorf("%s : le jeton apparaît dans le message", name)
		}
		if name != "jeton faux" && !strings.Contains(err.Error(), "/-/user_settings/personal_access_tokens?name=Argonis&scopes=read_api,read_repository") {
			t.Errorf("%s : le lien de création pré-rempli manque : %v", name, err)
		}
	}
	if _, err := (&Client{Kind: GitLab, Base: "http://127.0.0.1:1", Token: "x"}).Repos(ctx); err == nil || !strings.Contains(err.Error(), "injoignable") {
		t.Errorf("forge injoignable : %v", err)
	}
}

func TestForgejoListsAndExplainsScopes(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "token bon":
			_, _ = w.Write([]byte(`[{"full_name":"moi/infra","default_branch":"main","private":true,"clone_url":"https://codeberg.org/moi/infra.git"},{"full_name":"moi/vieux","archived":true}]`))
		case "token sans-droit":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"token does not have at least one of required scope(s): [read:repository]"}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()
	rs, err := (&Client{Kind: Forgejo, Base: srv.URL, Token: "bon"}).Repos(ctx)
	if err != nil || len(rs) != 1 || rs[0].FullName != "moi/infra" {
		t.Fatalf("les dépôts archivés sont écartés : %+v %v", rs, err)
	}
	_, err = (&Client{Kind: Forgejo, Base: srv.URL, Token: "sans-droit"}).Repos(ctx)
	if err == nil || !strings.Contains(err.Error(), "droit manquant au jeton : il lui faut repository : Read, user : Read") {
		t.Errorf("%v", err)
	}
}

// Une forge en http:// sur le réseau ne reçoit pas le jeton : la requête n'est pas faite.
func TestTokenNeverInClear(t *testing.T) {
	asked := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	t.Cleanup(srv.Close)
	c := Client{Kind: GitLab, Base: strings.Replace(srv.URL, "127.0.0.1", "argonis-test.invalid", 1), Token: "glpat-bon"}
	if _, err := c.Repos(context.Background()); err == nil || !strings.Contains(err.Error(), "https://") || asked {
		t.Errorf("forge en http : %v", err)
	}
	if !Secure("http://localhost:3000") || !Secure("http://[::1]:3000") || Secure("http://10.0.0.2") || Secure("gitlab.com") {
		t.Error("Secure")
	}
}
