package collector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/forge"
	"github.com/LightInn/argonis/internal/store"
)

// fakeGitLabSrv : un GitLab qui accepte le jeton glpat-bon, avec un dépôt privé infra/k8s.
func fakeGitLabSrv(t *testing.T) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("PRIVATE-TOKEN") != "glpat-bon" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		project := `{"path_with_namespace":"infra/k8s","default_branch":"main","visibility":"private","http_url_to_repo":"` + srv.URL + `/infra/k8s.git"}`
		switch {
		case r.URL.Path == "/api/v4/personal_access_tokens/self":
			_, _ = w.Write([]byte(`{"active":true,"scopes":["read_api","read_repository"]}`))
		case r.URL.Path == "/api/v4/projects":
			_, _ = w.Write([]byte(`[` + project + `]`))
		case r.URL.RawPath == "/api/v4/projects/infra%2Fk8s":
			_, _ = w.Write([]byte(project))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Un dépôt GitLab privé : sa forge et son jeton suffisent pour le lister, le cocher et le tester.
func TestForgeReposAreListedAndChecked(t *testing.T) {
	ctx := context.Background()
	gl := fakeGitLabSrv(t)
	b, st := prBumper(t, (&fakeGH{}).start(t))
	cfg := b.snapshot()
	cfg.Token = "" // GitLab seul
	cfg.Forge = forge.Client{Kind: forge.GitLab, Base: gl.URL, Token: "glpat-bon"}
	b.Apply(ctx, cfg)
	if !st.RepoCatalog(ctx).Pending {
		t.Fatal("un jeton de forge demande la liste de ses dépôts")
	}
	b.catalogTick(ctx)
	c := st.RepoCatalog(ctx)
	if c.Message != "" || len(c.Repos) != 1 || c.Repos[0].URL != gl.URL+"/infra/k8s.git" || !strings.HasPrefix(c.Repos[0].Forge, "GitLab ") {
		t.Fatalf("%+v", c)
	}

	cfg.Repos = []BumpRepo{{Name: "k8s", URL: gl.URL + "/infra/k8s.git"}, {Name: "absent", URL: gl.URL + "/infra/absent.git"}}
	b.Apply(ctx, cfg)
	res := b.TestConnector(ctx)
	if !res.Repos[0].OK || !strings.Contains(res.Repos[0].Message, "infra/k8s lisible") {
		t.Errorf("dépôt lisible : %+v", res.Repos[0])
	}
	if res.Repos[1].OK || !strings.Contains(res.Repos[1].Message, "dépôt infra/absent introuvable") {
		t.Errorf("dépôt introuvable : %+v", res.Repos[1])
	}

	// Un jeton refusé : le catalogue dit quoi faire, sans le jeton.
	cfg.Forge.Token = "glpat-faux"
	b.Apply(ctx, cfg)
	b.catalogTick(ctx)
	if c := st.RepoCatalog(ctx); !strings.Contains(c.Message, "jeton refusé") || !strings.Contains(c.Message, "personal_access_tokens?name=Argonis") || strings.Contains(c.Message, "glpat-faux") {
		t.Errorf("%q", c.Message)
	}
	raw, _ := st.Meta(ctx, store.MetaRepoCatalog)
	if strings.Contains(raw, "glpat") {
		t.Fatal("le jeton ne doit pas sortir")
	}
}

// git reçoit le jeton de la forge pour son hôte seulement, et jamais celui de GitHub ailleurs.
func TestGitAuthMatchesTheHost(t *testing.T) {
	b, _ := prBumper(t, (&fakeGH{}).start(t))
	cfg := b.snapshot()
	cfg.Token = "ghp-x"
	cfg.Forge = forge.Client{Kind: forge.Forgejo, Base: "https://codeberg.org/", Token: "fj-x"}
	b.Apply(context.Background(), cfg)
	for u, want := range map[string]string{
		"https://github.com/o/infra.git":     "http.https://github.com/.extraheader",
		"https://codeberg.org/moi/infra.git": "http.https://codeberg.org/.extraheader",
		"https://codeberg.org.evil/x.git":    "",
		"https://gitlab.com/o/x.git":         "",
	} {
		env := strings.Join(b.gitAuth(u), " ")
		if (want == "") != (env == "") || !strings.Contains(env, want) {
			t.Errorf("%s : %q", u, env)
		}
	}
	// Une forge en http:// sur le réseau : git ne reçoit pas le jeton (il partirait en clair).
	cfg.Forge = forge.Client{Kind: forge.GitLab, Base: "http://gitlab.lan", Token: "gl-x"}
	b.Apply(context.Background(), cfg)
	if env := b.gitAuth("http://gitlab.lan/o/x.git"); env != nil {
		t.Errorf("http : %q", env)
	}
}
