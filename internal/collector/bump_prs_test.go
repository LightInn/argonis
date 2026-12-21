package collector

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/forge"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

type fakeGH struct {
	mu       sync.Mutex
	prs      string // nœuds GraphQL
	files    map[string]string
	status   int
	delay    time.Duration
	gql, fil atomic.Int32
	orgs     string
	repoCode map[string]int  // /repos/o/n → code HTTP (404…) ; absent : 200
	forbid   map[string]bool // chemins refusés au jeton (403 « not accessible »)
	user     string          // réponse de /user/repos
}

func prNode(n int, author, branch string, updated time.Time) string {
	return fmt.Sprintf(`{"number":%d,"title":"update %d","url":"https://github.com/o/r/pull/%d","headRefName":%q,"isDraft":false,"merged":false,"mergedAt":null,
"updatedAt":%q,"mergeable":"MERGEABLE","author":{"login":%q},"commits":{"nodes":[]}}`, n, n, n, branch, updated.UTC().Format(time.RFC3339), author)
}

const tagPatch = "@@ -17,7 +17,7 @@\\n         repository: infisical/infisical\\n-        tag: \\\"v0.167.23\\\"\\n+        tag: \\\"v0.167.28\\\"\\n         pullPolicy: IfNotPresent"

func (f *fakeGH) start(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		prs, status, delay, orgs := f.prs, f.status, f.delay, f.orgs
		f.mu.Unlock()
		time.Sleep(delay)
		if status != 0 {
			http.Error(w, `{"message":"boom"}`, status)
			return
		}
		switch {
		case f.forbid[r.URL.Path]:
			http.Error(w, `{"message":"Resource not accessible by personal access token"}`, http.StatusForbidden)
		case r.URL.Path == "/user/repos":
			_, _ = fmt.Fprint(w, f.user)
		case r.URL.Path == "/graphql":
			f.gql.Add(1)
			_, _ = fmt.Fprintf(w, `{"data":{"repository":{"pullRequests":{"nodes":[%s]}}}}`, prs)
		case strings.HasPrefix(r.URL.Path, "/orgs/"):
			_, _ = fmt.Fprint(w, orgs)
		case strings.Count(r.URL.Path, "/") == 3 && strings.HasPrefix(r.URL.Path, "/repos/"):
			if c := f.repoCode[strings.TrimPrefix(r.URL.Path, "/repos/")]; c != 0 {
				http.Error(w, `{"message":"Not Found"}`, c)
				return
			}
			_, _ = fmt.Fprintf(w, `{"full_name":%q,"default_branch":"main"}`, strings.TrimPrefix(r.URL.Path, "/repos/"))
		case strings.Contains(r.URL.Path, "/files"):
			f.fil.Add(1)
			parts := strings.Split(r.URL.Path, "/")
			n := parts[len(parts)-2]
			_, _ = fmt.Fprintf(w, `[{"filename":"flux/tooling/apps/infisical/helmrelease.yaml","patch":"%s"}]`, f.files[n])
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func prBumper(t *testing.T, gh *httptest.Server, repos ...BumpRepo) (*Bumper, *store.Store) {
	t.Helper()
	st := storetest.Open(t)
	b := &Bumper{Store: st, Dir: t.TempDir()}
	b.Apply(context.Background(), BumperConfig{Repos: repos, Token: "ghp_SECRETREAD", Every: time.Hour, PREvery: time.Hour, GitHubBase: gh.URL})
	return b, st
}

var infraRepo = BumpRepo{Name: "infra", URL: "https://github.com/o/r.git", Branch: "main"}

func TestSyncPRsStoresMatchableChanges(t *testing.T) {
	upd := time.Now().Add(-time.Hour)
	f := &fakeGH{prs: prNode(457, "renovate[bot]", "renovate/infisical-0.x", upd), files: map[string]string{"457": tagPatch}}
	b, st := prBumper(t, f.start(t), infraRepo)
	if err := b.SyncPRs(context.Background()); err != nil {
		t.Fatal(err)
	}
	prs, _ := st.RepoPRs(context.Background())
	if len(prs) != 1 || prs[0].Scope != "infra" || prs[0].Number != 457 || len(prs[0].Changes) != 1 ||
		prs[0].Changes[0].Old != "v0.167.23" || prs[0].Changes[0].New != "v0.167.28" || !strings.Contains(prs[0].Changes[0].Context, "infisical/infisical") {
		t.Fatalf("%+v", prs)
	}
}

func TestSyncPRsOnlyReadsFilesOfChangedPRs(t *testing.T) {
	upd := time.Now().Add(-time.Hour)
	f := &fakeGH{prs: prNode(457, "renovate[bot]", "renovate/x", upd), files: map[string]string{"457": tagPatch, "458": tagPatch}}
	b, st := prBumper(t, f.start(t), infraRepo)
	ctx := context.Background()
	_ = b.SyncPRs(ctx)
	_ = b.SyncPRs(ctx)
	if f.fil.Load() != 1 {
		t.Fatalf("la PR inchangée ne doit pas être relue : %d lecture(s) de fichiers", f.fil.Load())
	}
	if prs, _ := st.RepoPRs(ctx); len(prs) != 1 || len(prs[0].Changes) != 1 {
		t.Fatalf("les changements d'une PR inchangée sont gardés : %+v", prs)
	}
	f.mu.Lock()
	f.prs = prNode(457, "renovate[bot]", "renovate/x", upd.Add(time.Minute)) + "," + prNode(458, "renovate[bot]", "renovate/y", upd)
	f.mu.Unlock()
	_ = b.SyncPRs(ctx)
	if f.fil.Load() != 3 {
		t.Fatalf("une PR modifiée et une nouvelle : 2 lectures de plus, au total %d", f.fil.Load())
	}
}

func TestSyncPRsKeepsOldOnError(t *testing.T) {
	upd := time.Now().Add(-time.Hour)
	f := &fakeGH{prs: prNode(457, "renovate[bot]", "renovate/x", upd), files: map[string]string{"457": tagPatch}}
	b, st := prBumper(t, f.start(t), infraRepo)
	ctx := context.Background()
	_ = b.SyncPRs(ctx)
	f.mu.Lock()
	f.status = http.StatusBadGateway
	f.mu.Unlock()
	if err := b.SyncPRs(ctx); err == nil {
		t.Fatal("l'erreur doit être remontée")
	}
	if prs, _ := st.RepoPRs(ctx); len(prs) != 1 {
		t.Fatalf("l'ancien état reste : %+v", prs)
	}
	msg, _ := st.Meta(ctx, store.MetaPRMessage)
	if msg == "" || strings.Contains(msg, "SECRETREAD") {
		t.Fatalf("message = %q", msg)
	}
}

func TestSyncPRsIgnoresNonRenovate(t *testing.T) {
	upd := time.Now().Add(-time.Hour)
	f := &fakeGH{
		prs:   prNode(1, "alice", "feature/x", upd) + "," + prNode(2, "renovate[bot]", "chore/deps", upd) + "," + prNode(3, "bob", "renovate/self-hosted", upd),
		files: map[string]string{"2": tagPatch, "3": tagPatch},
	}
	b, st := prBumper(t, f.start(t), infraRepo)
	_ = b.SyncPRs(context.Background())
	prs, _ := st.RepoPRs(context.Background())
	if len(prs) != 2 {
		t.Fatalf("Renovate : auteur « renovate » ou branche renovate/ ; vu %+v", prs)
	}
}

func TestExpandOrgSkipsArchivedAndNamesRepos(t *testing.T) {
	f := &fakeGH{orgs: `[{"full_name":"rhyzom-io/infra","archived":false},{"full_name":"rhyzom-io/old","archived":true}]`}
	gh := f.start(t)
	repos, err := ParseBumpRepos("github:rhyzom-io/*\nmine=https://github.com/o/mine.git@dev")
	if err != nil || len(repos) != 2 || repos[0].Group != "rhyzom-io" {
		t.Fatalf("%+v %v", repos, err)
	}
	b, _ := prBumper(t, gh, repos...)
	got, warns := b.repos(context.Background())
	if len(warns) != 0 || len(got) != 2 || got[0].Name != "infra" || got[0].URL != "https://github.com/rhyzom-io/infra.git" || got[1].Name != "mine" {
		t.Fatalf("%+v %v", got, warns)
	}
}

func TestApplyRemovesRepoData(t *testing.T) {
	upd := time.Now().Add(-time.Hour)
	f := &fakeGH{prs: prNode(457, "renovate[bot]", "renovate/x", upd), files: map[string]string{"457": tagPatch}}
	b, st := prBumper(t, f.start(t), infraRepo)
	ctx := context.Background()
	_ = b.SyncPRs(ctx)
	_ = st.ReplaceBumps(ctx, "infra", []store.Bump{{ID: "i1", Scope: "infra", Kind: "image", Name: "x", Current: "1", Latest: "2"}})
	b.Apply(context.Background(), BumperConfig{Repos: nil, Every: time.Hour, PREvery: time.Hour})
	if prs, _ := st.RepoPRs(ctx); len(prs) != 0 {
		t.Errorf("PR du dépôt retiré : %+v", prs)
	}
	if bs, _ := st.Bumps(ctx, false); len(bs) != 0 {
		t.Errorf("mises à jour du dépôt retiré : %+v", bs)
	}
}

func TestSyncNeverOverlaps(t *testing.T) {
	upd := time.Now()
	f := &fakeGH{prs: prNode(1, "renovate[bot]", "renovate/x", upd), files: map[string]string{"1": tagPatch}, delay: 150 * time.Millisecond}
	b, _ := prBumper(t, f.start(t), infraRepo)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); _ = b.SyncPRs(context.Background()) }()
	}
	wg.Wait()
	if n := f.gql.Load(); n != 2 { // une synchronisation = une requête OPEN et une MERGED
		t.Fatalf("une seule synchronisation à la fois : %d requêtes de liste", n)
	}
}

func TestStartPRSyncDoesNotBlock(t *testing.T) {
	f := &fakeGH{prs: prNode(1, "renovate[bot]", "renovate/x", time.Now()), files: map[string]string{"1": tagPatch}, delay: 400 * time.Millisecond}
	b, _ := prBumper(t, f.start(t), infraRepo)
	t0 := time.Now()
	b.startPRSync(context.Background())
	if time.Since(t0) > 100*time.Millisecond {
		t.Fatalf("la boucle ne doit pas attendre GitHub : %v", time.Since(t0))
	}
}

// Une organisation Forgejo ou un groupe GitLab entier se suit comme une organisation GitHub :
// ses dépôts sont relus, ceux créés ensuite compris (plan du tour 7, parcours 2).
func TestExpandForgeGroups(t *testing.T) {
	var made atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/orgs/infra/repos":
			list := `{"full_name":"infra/deploy","default_branch":"main","private":true,"clone_url":"http://127.0.0.1/infra/deploy.git"}`
			if made.Load() {
				list += `,{"full_name":"infra/nouveau","default_branch":"trunk","clone_url":"http://127.0.0.1/infra/nouveau.git"}`
			}
			_, _ = w.Write([]byte("[" + list + "]"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	repos, err := ParseBumpRepos("forgejo:infra/*\ngitlab:infra/sous/*")
	if err != nil || len(repos) != 2 || repos[0].GroupKind != forge.Forgejo || repos[1].Group != "infra/sous" || repos[1].GroupKind != forge.GitLab {
		t.Fatalf("%+v %v", repos, err)
	}
	if _, err := ParseBumpRepos("forgejo:infra/sous/*"); err == nil {
		t.Error("Forgejo n'a pas de sous-organisation")
	}
	st := storetest.Open(t)
	b := &Bumper{Store: st, Dir: t.TempDir()}
	b.Apply(context.Background(), BumperConfig{Repos: repos[:1], Forge: forge.Client{Kind: forge.Forgejo, Base: srv.URL, Token: "lecture"}})
	got, warns := b.repos(context.Background())
	if len(warns) != 0 || len(got) != 1 || got[0].Name != "deploy" || got[0].URL != "http://127.0.0.1/infra/deploy.git" || got[0].Branch != "main" {
		t.Fatalf("%+v %v", got, warns)
	}
	// Un dépôt créé ensuite est suivi au tour suivant (après expansionTTL).
	made.Store(true)
	b.mu.Lock()
	for k, e := range b.expanded {
		e.at = e.at.Add(-expansionTTL - time.Minute)
		b.expanded[k] = e
	}
	b.mu.Unlock()
	if got, _ = b.repos(context.Background()); len(got) != 2 || got[1].Name != "nouveau" || got[1].Branch != "trunk" {
		t.Fatalf("dépôt créé ensuite : %+v", got)
	}
	// Un groupe GitLab lit ses sous-groupes : deux dépôts de même nom dans deux sous-groupes
	// restent deux dépôts, nommés par leur chemin sous le groupe.
	gl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v4/groups/plate/projects" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`[{"path_with_namespace":"plate/prod/deploy","default_branch":"main","http_url_to_repo":"http://127.0.0.1/plate/prod/deploy.git"},
			{"path_with_namespace":"plate/staging/deploy","default_branch":"main","http_url_to_repo":"http://127.0.0.1/plate/staging/deploy.git"},
			{"path_with_namespace":"plate/outils","default_branch":"main","http_url_to_repo":"http://127.0.0.1/plate/outils.git"}]`))
	}))
	t.Cleanup(gl.Close)
	plate, err := ParseBumpRepos("gitlab:plate/*")
	if err != nil {
		t.Fatal(err)
	}
	b.Apply(context.Background(), BumperConfig{Repos: plate, Forge: forge.Client{Kind: forge.GitLab, Base: gl.URL, Token: "lecture"}})
	got, warns = b.repos(context.Background())
	var names []string
	for _, r := range got {
		names = append(names, r.Name)
	}
	if len(warns) != 0 || strings.Join(names, " ") != "prod-deploy staging-deploy outils" {
		t.Fatalf("sous-groupes : %v %v", names, warns)
	}
	// Un même nom venu d'un autre groupe est dit, pas perdu en silence.
	both, err := ParseBumpRepos("gitlab:plate/*\noutils=https://exemple.fr/autre/outils.git")
	if err != nil {
		t.Fatal(err)
	}
	b.Apply(context.Background(), BumperConfig{Repos: []BumpRepo{both[1], both[0]}, Forge: forge.Client{Kind: forge.GitLab, Base: gl.URL, Token: "lecture"}})
	if _, warns = b.repos(context.Background()); len(warns) != 1 || !strings.Contains(warns[0], "plate/outils.git ignoré, un autre dépôt s'appelle déjà outils") {
		t.Errorf("collision entre groupes : %v", warns)
	}
	// Un groupe d'une forge qui n'est pas celle des réglages le dit.
	b.Apply(context.Background(), BumperConfig{Repos: repos[1:], Forge: forge.Client{Kind: forge.Forgejo, Base: srv.URL, Token: "lecture"}})
	if _, warns = b.repos(context.Background()); len(warns) != 1 || !strings.Contains(warns[0], "gitlab:infra/sous/* : aucune forge gitlab réglée") {
		t.Errorf("forge absente : %v", warns)
	}
}
