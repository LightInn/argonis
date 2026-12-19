package bump

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
)

func TestVersions(t *testing.T) {
	cur, _ := ParseVersion("1.25.3")
	got, ok := Newest(cur, []string{"1.25.4", "1.26.0", "1.27.0-rc1", "1.26.1-alpine", "latest", "2.0", "1.26.1"})
	if !ok || got != "1.26.1" {
		t.Fatalf("Newest = %q", got)
	}
	alp, _ := ParseVersion("3.19-alpine")
	if got, _ := Newest(alp, []string{"3.20-alpine", "3.21", "3.21-alpine3.20"}); got != "3.20-alpine" {
		t.Fatalf("variante : %q", got)
	}
	a, _ := ParseVersion("0.4.1")
	b, _ := ParseVersion("0.5.0")
	if UpdateType(a, b) != Major {
		t.Fatal("0.x : un saut mineur est cassant")
	}
	c, _ := ParseVersion("1.2.3")
	d, _ := ParseVersion("1.2.9")
	if UpdateType(c, d) != Patch {
		t.Fatal("patch")
	}
	if formatLike(Version{Prefix: "v", Nums: []int{4}}, Version{Nums: []int{5, 1, 0}}, false, "5.1.0") != "v5" {
		t.Fatal("précision et préfixe conservés")
	}
}

const gitops = `
apiVersion: source.toolkit.fluxcd.io/v1
kind: HelmRepository
metadata: {name: bitnami, namespace: flux-system}
spec:
  url: https://charts.example.org/
---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata: {name: redis}
spec:
  chart:
    spec:
      chart: redis
      version: 19.0.1
      sourceRef: {kind: HelmRepository, name: bitnami}
---
apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:
        - name: web
          image: ghcr.io/me/web:1.2.0
        - name: side
          image: getmeili/meilisearch:latest
        - name: pinned
          image: nginx@sha256:abcd
`

func TestExtractAndRewrite(t *testing.T) {
	dir := t.TempDir()
	write := func(p, s string) {
		t.Helper()
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("clusters/prod/apps.yaml", gitops)
	write("clusters/prod/kustomization.yaml", "images:\n  - name: app\n    newName: registry.io/app\n    newTag: 3.1.0\n")
	write("infra/main.tf", `
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    local = {
      source = "./x"
    }
  }
}
module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "5.1.2"
}
module "git" {
  source = "git::https://example.org/x.git"
}
`)
	write("ansible/requirements.yml", "collections:\n  - name: community.general\n    version: 8.0.0\nroles:\n  - name: geerlingguy.docker\n    version: 7.0.0\n")
	write("Dockerfile", "FROM golang:1.22 AS build\nFROM scratch\nFROM alpine:3.19\n")
	write(".github/workflows/ci.yml", "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v5.1.0 # pin\n")

	deps, err := ScanDir(dir, "gitops")
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]Dep{}
	for _, d := range deps {
		have[d.Kind+"|"+d.Name] = d
	}
	want := []string{
		"helm|redis", "image|ghcr.io/me/web", "image|getmeili/meilisearch", "image|registry.io/app",
		"terraform-provider|hashicorp/aws", "terraform-module|terraform-aws-modules/vpc/aws",
		"ansible-collection|community.general", "ansible-role|geerlingguy.docker",
		"image|golang", "image|alpine", "github-action|actions/checkout", "github-action|docker/build-push-action",
	}
	for _, w := range want {
		if _, ok := have[w]; !ok {
			t.Errorf("dépendance non repérée : %s (reçu %v)", w, keys(have))
		}
	}
	if h := have["helm|redis"]; h.Registry != "https://charts.example.org" || h.Current != "19.0.1" {
		t.Errorf("chart Flux : %+v", h)
	}
	if p := have["terraform-provider|hashicorp/aws"]; p.Current != "5.0" || p.Constraint != "~>" {
		t.Errorf("provider : %+v", p)
	}
	if _, ok := have["image|nginx"]; ok {
		t.Error("une image épinglée par condensat ne doit pas être touchée")
	}

	// Réécriture.
	ups := []Update{
		{Dep: have["image|ghcr.io/me/web"], Latest: "1.3.0"},
		{Dep: have["image|getmeili/meilisearch"], Latest: "v1.12.0"},
		{Dep: have["helm|redis"], Latest: "20.1.0"},
		{Dep: have["terraform-provider|hashicorp/aws"], Latest: "6.1"},
		{Dep: have["image|registry.io/app"], Latest: "3.2.0"},
		{Dep: have["github-action|docker/build-push-action"], Latest: "v6.2.0"},
	}
	ups[0].Repo = ""
	applied, skipped, err := Rewrite(dir, ups)
	if err != nil || len(skipped) != 0 || len(applied) != len(ups) {
		t.Fatalf("applied=%d skipped=%d err=%v", len(applied), len(skipped), err)
	}
	read := func(p string) string { b, _ := os.ReadFile(filepath.Join(dir, p)); return string(b) }
	for p, subs := range map[string][]string{
		"clusters/prod/apps.yaml":          {"image: ghcr.io/me/web:1.3.0", "image: getmeili/meilisearch:v1.12.0", "version: 20.1.0"},
		"clusters/prod/kustomization.yaml": {"newTag: 3.2.0"},
		"infra/main.tf":                    {`version = "~> 6.1"`, `version = "5.1.2"`},
		".github/workflows/ci.yml":         {"build-push-action@v6.2.0 # pin", "checkout@v4"},
	} {
		for _, s := range subs {
			if !strings.Contains(read(p), s) {
				t.Errorf("%s ne contient pas %q :\n%s", p, s, read(p))
			}
		}
	}
	// Une ligne modifiée entre-temps n'est pas devinée.
	_, skipped, _ = Rewrite(dir, ups[:1])
	if len(skipped) != 1 {
		t.Fatalf("mise à jour périmée appliquée : %d ignorée(s)", len(skipped))
	}
}

func keys(m map[string]Dep) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestCheckers(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/providers/hashicorp/aws/versions", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"versions": []map[string]string{{"version": "5.0.0"}, {"version": "5.9.0"}, {"version": "6.1.0"}, {"version": "6.2.0-beta1"}}})
	})
	mux.HandleFunc("/v1/providers/hashicorp/aws", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"source": "https://github.com/hashicorp/terraform-provider-aws"})
	})
	mux.HandleFunc("/repos/hashicorp/terraform-provider-aws/releases", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"tag_name": "v6.1.0", "body": "Nouveautés 6.1", "html_url": "https://github.com/x/y/releases/tag/v6.1.0"},
			{"tag_name": "v5.9.0", "body": "Correctifs 5.9"},
			{"tag_name": "v5.0.0", "body": "ancienne"},
		})
	})
	mux.HandleFunc("/index.yaml", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("entries:\n  redis:\n    - version: 19.2.0\n      sources: [https://example.org/none]\n    - version: 19.0.1\n    - version: 20.0.0-rc1\n"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := NewChecker("")
	c.TerraformAPI, c.GitHubAPI = srv.URL, srv.URL
	c.ListTags = func(_ context.Context, _ string) ([]string, error) {
		return []string{"v1.9.0", "v1.12.0", "v1.12.1-rc1", "latest"}, nil
	}
	c.Labels = func(context.Context, string) map[string]string {
		return map[string]string{"org.opencontainers.image.source": "https://github.com/meilisearch/meilisearch"}
	}
	ctx := context.Background()

	u, err := c.Check(ctx, Dep{Kind: KindProvider, Name: "hashicorp/aws", Current: "5.0", Constraint: "~>"})
	if err != nil || u == nil {
		t.Fatalf("provider : %v %v", u, err)
	}
	if u.Latest != "6.1" || u.Type != Major || !strings.Contains(u.Notes, "Nouveautés 6.1") || !strings.Contains(u.Notes, "Correctifs 5.9") || strings.Contains(u.Notes, "ancienne") {
		t.Fatalf("provider : %+v", u)
	}

	u, err = c.Check(ctx, Dep{Kind: KindHelm, Name: "redis", Current: "19.0.1", Registry: srv.URL})
	if err != nil || u == nil || u.Latest != "19.2.0" || u.Type != Minor {
		t.Fatalf("helm : %+v %v", u, err)
	}

	// Un tag flottant : on propose la dernière version numérotée, à épingler.
	u, err = c.Check(ctx, Dep{Kind: KindImage, Name: "getmeili/meilisearch", Current: "latest"})
	if err != nil || u == nil || !u.Floating || u.Latest != "v1.12.0" {
		t.Fatalf("latest : %+v %v", u, err)
	}
	if u.SourceURL != "https://github.com/meilisearch/meilisearch" {
		t.Fatalf("source : %q", u.SourceURL)
	}
	// À jour : rien.
	u, err = c.Check(ctx, Dep{Kind: KindImage, Name: "getmeili/meilisearch", Current: "v1.12.0"})
	if err != nil || u != nil {
		t.Fatalf("à jour : %+v %v", u, err)
	}
}

func TestRegistriesKeychain(t *testing.T) {
	p := filepath.Join(t.TempDir(), "registries.yaml")
	if err := os.WriteFile(p, []byte("mirrors:\n  docker.io:\n    endpoint: [\"https://harbor.exemple.org\"]\nconfigs:\n  \"harbor.exemple.org\":\n    auth:\n      username: robot$ci\n      password: secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	kc := RegistriesKeychain(p)
	reg, _ := name.NewRegistry("harbor.exemple.org")
	a, err := kc.Resolve(reg)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := a.Authorization()
	if cfg.Username != "robot$ci" || cfg.Password != "secret" {
		t.Errorf("identifiants : %+v", cfg)
	}
	other, _ := name.NewRegistry("ghcr.io")
	if a, _ := kc.Resolve(other); a != authn.Anonymous {
		t.Error("un autre registre ne doit pas recevoir ces identifiants")
	}
}

func TestParseRegistries(t *testing.T) {
	kc := ParseRegistries([]byte("configs:\n  \"https://harbor.x/\":\n    auth: {username: robot, password: pw}\n  autre.y:\n    auth: {auth: dTpw}\n"))
	for host, want := range map[string]string{"harbor.x": "robot", "autre.y": "dTpw", "inconnu.z": ""} { // autre.y : champ auth conservé tel quel
		reg, _ := name.NewRegistry(host)
		a, err := kc.Resolve(reg)
		if err != nil {
			t.Fatal(err)
		}
		cfg, _ := a.Authorization()
		if got := cfg.Username + cfg.Auth; got != want {
			t.Errorf("%s : %q, attendu %q", host, got, want)
		}
	}
	if reg, _ := name.NewRegistry("x.y"); ParseRegistries([]byte("configs: [pas")) == nil {
		t.Fatal("un fichier mal formé donne un trousseau vide, pas nil")
	} else if a, _ := ParseRegistries(nil).Resolve(reg); a != authn.Anonymous {
		t.Fatal("anonyme attendu")
	}
}

// Verify dit « à jour » seulement quand la version en cours figure bien dans ce que le registre
// publie : une liste vide (registre privé muet) ne prouve rien.
func TestVerifyUpToDate(t *testing.T) {
	ctx := context.Background()
	c := &Checker{HTTP: http.DefaultClient}
	for _, tc := range []struct {
		name     string
		tags     []string
		current  string
		upToDate bool
		latest   string
	}{
		{"à jour", []string{"1.1.0", "1.2.0", "latest"}, "1.2.0", true, ""},
		{"plus récente", []string{"1.2.0", "1.3.0"}, "1.2.0", false, "1.3.0"},
		{"liste vide", nil, "1.2.0", false, ""},
		{"version absente", []string{"1.1.0"}, "1.2.0", false, ""},
		{"tag flottant", []string{"1.2.0"}, "latest", false, "1.2.0"},
	} {
		c.ListTags = func(context.Context, string) ([]string, error) { return tc.tags, nil }
		c.Labels = func(context.Context, string) map[string]string { return nil }
		u, up, err := c.Verify(ctx, Dep{Kind: KindImage, Name: "x/y", Current: tc.current})
		if err != nil || up != tc.upToDate || (u == nil) != (tc.latest == "") || (u != nil && u.Latest != tc.latest) {
			t.Errorf("%s : u=%+v up=%v err=%v", tc.name, u, up, err)
		}
	}
}

// Chart sans dépôt connu : ArtifactHub, en ne retenant que le paquet qui publie la version qui tourne.
func TestVerifyHelmArtifactHub(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch r.URL.Path {
		case "/api/v1/packages/search":
			if r.URL.Query().Get("kind") != "0" || r.URL.Query().Get("ts_query_web") != "gatus" {
				t.Errorf("requête : %s", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(`{"packages":[
				{"name":"gatus","repository":{"name":"twin"}},
				{"name":"gatus","repository":{"name":"geek-cookbook"}},
				{"name":"status-stack","repository":{"name":"quench"}}]}`))
		case "/api/v1/packages/helm/twin/gatus":
			_, _ = w.Write([]byte(`{"available_versions":[{"version":"1.5.0"},{"version":"1.4.5"},{"version":"1.6.0-rc1","prerelease":true}]}`))
		case "/api/v1/packages/helm/geek-cookbook/gatus":
			_, _ = w.Write([]byte(`{"available_versions":[{"version":"1.1.2"},{"version":"1.0.0"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := &Checker{HTTP: srv.Client(), ArtifactHubAPI: srv.URL, ArtifactHubEvery: -1}
	ctx := context.Background()
	u, up, err := c.Verify(ctx, Dep{Kind: KindHelm, Name: "gatus", Current: "1.5.0"})
	if err != nil || !up || u != nil {
		t.Errorf("à jour : u=%+v up=%v err=%v", u, up, err)
	}
	u, up, err = c.Verify(ctx, Dep{Kind: KindHelm, Name: "gatus", Current: "1.4.5"})
	if err != nil || up || u == nil || u.Latest != "1.5.0" {
		t.Errorf("plus récente : u=%+v up=%v err=%v", u, up, err)
	}
	// Version qu'aucun paquet ne publie : on ne sait pas lequel c'est.
	if _, up, err = c.Verify(ctx, Dep{Kind: KindHelm, Name: "gatus", Current: "9.9.9"}); err == nil || !errors.Is(err, ErrUnresolved) || up {
		t.Errorf("version inconnue : up=%v err=%v", up, err)
	}
	// Une version aussi générique que 0.0.1 ne suffit pas à reconnaître un chart par son nom.
	if _, up, err = c.Verify(ctx, Dep{Kind: KindHelm, Name: "gatus", Current: "0.0.1"}); !errors.Is(err, ErrUnresolved) || up {
		t.Errorf("0.0.1 : up=%v err=%v", up, err)
	}
	// Seul geek-cookbook publie 1.1.2 : c'est lui qu'on retient, et sa dernière version est 1.1.2.
	if _, up, err = c.Verify(ctx, Dep{Kind: KindHelm, Name: "gatus", Current: "1.1.2"}); !up || err != nil {
		t.Errorf("1.1.2 n'est publiée que par geek-cookbook, dont c'est la dernière : up=%v err=%v", up, err)
	}
	// Dépôt connu : ArtifactHub n'est pas interrogé.
	before := calls
	if _, _, err := c.Verify(ctx, Dep{Kind: KindHelm, Name: "gatus", Current: "1.5.0", Registry: srv.URL + "/charts"}); err == nil {
		t.Error("index du dépôt en 404 : une erreur est attendue")
	}
	if calls != before+1 { // l'index du dépôt (404 ici), pas ArtifactHub
		t.Errorf("appels : %d → %d", before, calls)
	}
}
