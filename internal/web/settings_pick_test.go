package web

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
)

func TestRepoPickerChecksTokenRepos(t *testing.T) {
	st := seed(t)
	ctx := context.Background()
	srv, err := New(st, "", "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	load := func() string { v, _ := settings.Load(ctx, st); return v["connectors.repos"] }

	// Sans liste : un bouton la demande au collecteur, et le panneau attend sa réponse.
	_, b, _ := get(t, h, "GET", "/parametres?tab=connectors", nil)
	if !strings.Contains(b, "Lister les dépôts du jeton") {
		t.Fatal("bouton de lecture des dépôts absent")
	}
	w := post(t, h, "/parametres/liste/catalog", url.Values{"key": {"connectors.repos"}}, true)
	if !st.RepoCatalog(ctx).Pending || !strings.Contains(w.Body.String(), "Lecture des dépôts du jeton") || !strings.Contains(w.Body.String(), `hx-trigger="every 3s"`) {
		t.Fatalf("demande : %s", w.Body.String())
	}

	if err := st.SetRepoCatalog(ctx, store.RepoCatalog{Repos: []store.CatalogRepo{{FullName: "o/infra", Branch: "main", Private: true}, {FullName: "o/site", Branch: "prod"}}}); err != nil {
		t.Fatal(err)
	}
	_, _ = st.TakeMeta(ctx, store.MetaRepoCatalogReq)
	_, b, _ = get(t, h, "GET", "/parametres?tab=connectors", nil)
	if !strings.Contains(b, `name="repo" value="o/infra"`) || !strings.Contains(b, "privé") || !strings.Contains(b, `placeholder="o/infra"`) {
		t.Fatal("les dépôts du jeton doivent être proposés à cocher, et servir d'exemple")
	}

	w = post(t, h, "/parametres/liste/pick", url.Values{"key": {"connectors.repos"}, "repo": {"o/infra"}}, true)
	if load() != "infra=https://github.com/o/infra.git@main" || !strings.Contains(w.Body.String(), "Sélection enregistrée") {
		t.Fatalf("sélection : %q %s", load(), w.Body.String())
	}
	if req, _ := st.Meta(ctx, store.MetaConnTest); req == "" {
		t.Error("une sélection doit faire vérifier les dépôts avec le jeton")
	}
	if !strings.Contains(w.Body.String(), `name="repo" value="o/infra" checked`) {
		t.Error("le dépôt choisi doit rester coché")
	}
	if w = post(t, h, "/parametres/liste/pick", url.Values{"key": {"connectors.repos"}, "repo": {"o/infra"}}, true); !strings.Contains(w.Body.String(), "Rien à enregistrer") {
		t.Error("même sélection : rien à enregistrer")
	}

	// Le résultat de la vérification s'affiche à côté du dépôt, avec les droits qui manquent.
	_, _ = st.TakeMeta(ctx, store.MetaConnTest)
	if err := st.SetMeta(ctx, store.MetaConnTestRes, `{"repos":[{"name":"infra","ok":false,"message":"le jeton lit o/infra mais n'a pas « Pull requests : Read-only »","missing":["Pull requests : Read-only"]}]}`); err != nil {
		t.Fatal(err)
	}
	_, b, _ = get(t, h, "GET", "/parametres?tab=connectors", nil)
	if !strings.Contains(b, `err-text">le jeton lit o/infra mais n&#39;a pas « Pull requests : Read-only »`) {
		t.Error("le droit manquant doit apparaître sous le dépôt")
	}

	// Décocher retire le dépôt.
	post(t, h, "/parametres/liste/pick", url.Values{"key": {"connectors.repos"}, "repo": {"o/site"}}, true)
	if load() != "site=https://github.com/o/site.git@prod" {
		t.Fatalf("décoché : %q", load())
	}
}

func TestListInputIsCheckedWhileTyping(t *testing.T) {
	st := seed(t)
	srv, err := New(st, "", "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	w := post(t, h, "/parametres/liste/check", url.Values{"key": {"connectors.repos"}, "value": {"o/infra"}}, true)
	if !strings.Contains(w.Body.String(), "ok-text") || !strings.Contains(w.Body.String(), "infra=https://github.com/o/infra.git") {
		t.Errorf("forme courte : %s", w.Body.String())
	}
	w = post(t, h, "/parametres/liste/check", url.Values{"key": {"origin.own_images"}, "value": {"https://harbor.x/p/app:1"}}, true)
	if !strings.Contains(w.Body.String(), "err-text") || !strings.Contains(w.Body.String(), "harbor.x/p/*") {
		t.Errorf("motif d'image : %s", w.Body.String())
	}
	if w = post(t, h, "/parametres/liste/check", url.Values{"key": {"watch.feeds"}, "value": {""}}, true); strings.TrimSpace(w.Body.String()) != "" {
		t.Errorf("rien saisi : %q", w.Body.String())
	}
	if v, _ := settings.Load(context.Background(), st); len(v) != 0 {
		t.Errorf("vérifier n'enregistre rien : %v", v)
	}
}

func TestOwnImagePrefixesAreOffered(t *testing.T) {
	st := seed(t)
	ctx := context.Background()
	if err := st.SyncTargets(ctx, "srv", []store.Target{{ID: "x", Kind: "container", Name: "api", Image: "harbor.x/calebasse/api:1.2"}}, ""); err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, "", "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	_, b, _ := get(t, h, "GET", "/parametres?tab=scan", nil)
	if !strings.Contains(b, `value="harbor.x/calebasse/*"`) || !strings.Contains(b, `placeholder="harbor.x/calebasse/*"`) {
		t.Fatal("le registre vu doit être proposé")
	}
	post(t, h, "/parametres/liste/pick", url.Values{"key": {"origin.own_images"}, "origin.own_images": {"harbor.x/calebasse/*"}}, true)
	v, _ := settings.Load(ctx, st)
	if v["origin.own_images"] != "harbor.x/calebasse/*" {
		t.Fatalf("%v", v)
	}
	if _, b, _ = get(t, h, "GET", "/parametres?tab=scan", nil); strings.Contains(b, `type="checkbox" name="origin.own_images" value="harbor.x/calebasse/*"`) {
		t.Error("un préfixe déjà ajouté ne se propose plus")
	}
}

func TestAmbiguousDeclarationsAskForATarget(t *testing.T) {
	st := seed(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:r", []store.Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}}, ""))
	must(st.SyncTargets(ctx, "srv", []store.Target{{ID: "n/container:redis", Kind: "container", Name: "redis", Image: "redis:7-alpine", Source: "image:r"}}, ""))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}, []store.PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.0.2"}}))
	must(st.ReplaceBumps(ctx, "a", []store.Bump{{ID: "a1", Scope: "a", Repo: "a", File: "x/redis.yaml", Line: 3, Kind: "image", Name: "redis", Current: "7-alpine", Latest: "8-alpine"}}))
	must(st.ReplaceBumps(ctx, "b", []store.Bump{{ID: "b1", Scope: "b", Repo: "b", File: "y/redis.yaml", Line: 9, Kind: "image", Name: "redis", Current: "7-alpine", Latest: "8-alpine"}}))
	must(st.SetMeta(ctx, store.MetaRepoCount, "2"))
	srv, err := New(st, "", "0.9.0")
	must(err)
	h := srv.Handler()
	_, b, _ := get(t, h, "GET", "/parametres?tab=connectors", nil)
	if !strings.Contains(b, "À rattacher") || !strings.Contains(b, `<option value="a:x/redis.yaml=redis">srv / redis</option>`) {
		t.Fatal("la déclaration ambiguë doit proposer ses cibles")
	}
	post(t, h, "/parametres/liste/pick", url.Values{"key": {"connectors.repo_map"}, "connectors.repo_map": {"a:x/redis.yaml=redis", ""}}, true)
	v, _ := settings.Load(ctx, st)
	if v["connectors.repo_map"] != "a:x/redis.yaml=redis" {
		t.Fatalf("%v", v)
	}
}
