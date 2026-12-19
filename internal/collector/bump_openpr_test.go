package collector

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/github"
	"github.com/LightInn/argonis/internal/store"
)

const (
	opFile    = "flux/apps/infisical/helmrelease.yaml"
	opContent = "values:\n  image:\n    repository: infisical/infisical\n    tag: v0.167.23\n"
)

// ghWrite : un faux GitHub qui note chaque écriture.
type ghWrite struct {
	mu          sync.Mutex
	writes      []string
	bodies      map[string]string
	branchSHAs  map[string]string // branche → sha ; absente : 404
	branchFile  string            // contenu du fichier sur la branche argonis déjà existante
	prNodes     string            // nœuds GraphQL
	failStatus  map[string]int    // "METHOD chemin" → code
	fileContent string
}

func (f *ghWrite) start(t *testing.T) *httptest.Server {
	t.Helper()
	f.bodies = map[string]string{}
	if f.fileContent == "" {
		f.fileContent = opContent
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		defer f.mu.Unlock()
		key := r.Method + " " + r.URL.Path
		if r.Method != http.MethodGet && r.URL.Path != "/graphql" {
			f.writes = append(f.writes, key)
			f.bodies[key] = string(body)
		}
		if c := f.failStatus[key]; c != 0 {
			w.WriteHeader(c)
			_, _ = fmt.Fprint(w, `{"message":"Resource not accessible by personal access token ghp_SECRETWRITE"}`)
			return
		}
		switch {
		case r.URL.Path == "/graphql":
			_, _ = fmt.Fprintf(w, `{"data":{"repository":{"pullRequests":{"nodes":[%s]}}}}`, f.prNodes)
		case key == "GET /repos/o/r":
			_, _ = fmt.Fprint(w, `{"full_name":"o/r","default_branch":"main"}`)
		case strings.HasPrefix(key, "GET /repos/o/r/git/ref/heads/"):
			if sha, ok := f.branchSHAs[strings.TrimPrefix(r.URL.Path, "/repos/o/r/git/ref/heads/")]; ok {
				_, _ = fmt.Fprintf(w, `{"object":{"sha":%q}}`, sha)
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprint(w, `{"message":"Not Found"}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/o/r/contents/"):
			c := f.fileContent
			if r.URL.Query().Get("ref") != "main" && f.branchFile != "" {
				c = f.branchFile
			}
			_, _ = fmt.Fprintf(w, `{"sha":"blob1","encoding":"base64","content":%q}`, base64.StdEncoding.EncodeToString([]byte(c)))
		case key == "POST /repos/o/r/git/refs":
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprint(w, `{}`)
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/repos/o/r/contents/"):
			_, _ = fmt.Fprint(w, `{"commit":{"sha":"c1"}}`)
		case key == "POST /repos/o/r/pulls":
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprint(w, `{"number":31,"html_url":"https://github.com/o/r/pull/31","title":"t"}`)
		default:
			t.Errorf("appel inattendu : %s", key)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func openPRBumper(t *testing.T, f *ghWrite, mod func(*BumperConfig)) (*Bumper, *store.Store) {
	t.Helper()
	if f.branchSHAs == nil {
		f.branchSHAs = map[string]string{"main": "base123"}
	}
	srv := f.start(t)
	b, st := prBumper(t, srv, BumpRepo{Name: "infra", URL: "https://github.com/o/r.git", Branch: "main"})
	cfg := b.snapshot()
	cfg.WriteToken, cfg.OpenPR = "ghp_SECRETWRITE", true
	if mod != nil {
		mod(&cfg)
	}
	b.Apply(context.Background(), cfg)
	if err := st.ReplaceBumps(context.Background(), "infra", []store.Bump{{
		ID: "i1", Scope: "infra", Repo: "infra", File: opFile, Line: 4, Kind: "image",
		Name: "infisical/infisical", Current: "v0.167.23", Latest: "v0.167.28", Type: "patch", URL: "https://github.com/Infisical/infisical/releases/tag/v0.167.28", Notes: "correctifs divers",
	}}); err != nil {
		t.Fatal(err)
	}
	return b, st
}

func opReq() store.OpenPRRequest {
	return store.OpenPRRequest{
		Repo: "infra", File: opFile, Name: "infisical/infisical", Line: 4, Current: "v0.167.23", Latest: "v0.167.28",
		ActionID: "a1", ActionTitle: "Mettre à jour infisical/infisical", Vulns: []string{"CVE-2026-0001", "CVE-2026-0002"}, Fixes: 2, Exploited: 1, Priority: 91,
	}
}

func TestOpenPRHappyPath(t *testing.T) {
	f := &ghWrite{}
	b, _ := openPRBumper(t, f, nil)
	res := b.OpenPR(context.Background(), opReq())
	if res.State != "ok" || res.URL != "https://github.com/o/r/pull/31" || res.Number != 31 || res.Existing {
		t.Fatalf("résultat : %+v", res)
	}
	want := []string{"POST /repos/o/r/git/refs", "PUT /repos/o/r/contents/" + opFile, "POST /repos/o/r/pulls"}
	if strings.Join(f.writes, "|") != strings.Join(want, "|") {
		t.Fatalf("écritures : %v", f.writes)
	}
	var ref map[string]string
	_ = json.Unmarshal([]byte(f.bodies["POST /repos/o/r/git/refs"]), &ref)
	if !strings.HasPrefix(ref["ref"], "refs/heads/argonis/") || ref["sha"] != "base123" {
		t.Errorf("branche : %v", ref)
	}
	var put map[string]string
	_ = json.Unmarshal([]byte(f.bodies["PUT /repos/o/r/contents/"+opFile]), &put)
	raw, _ := base64.StdEncoding.DecodeString(put["content"])
	if string(raw) != strings.Replace(opContent, "v0.167.23", "v0.167.28", 1) || put["branch"] != strings.TrimPrefix(ref["ref"], "refs/heads/") || put["sha"] != "blob1" {
		t.Errorf("commit : %q %v", raw, put)
	}
	var pr map[string]any
	_ = json.Unmarshal([]byte(f.bodies["POST /repos/o/r/pulls"]), &pr)
	body, _ := pr["body"].(string)
	for _, w := range []string{"CVE-2026-0001", "CVE-2026-0002", "91/100", "exploitée", "Mettre à jour infisical/infisical", "v0.167.23", "v0.167.28", opFile, "fusion", "correctifs divers"} {
		if !strings.Contains(body, w) {
			t.Errorf("corps sans %q :\n%s", w, body)
		}
	}
	if pr["base"] != "main" || pr["draft"] == true {
		t.Errorf("PR : %v", pr)
	}
	for _, w := range f.writes {
		if strings.Contains(w, "merge") {
			t.Errorf("fusion interdite : %s", w)
		}
	}
	if strings.Contains(body, "ghp_") {
		t.Error("jeton dans le corps")
	}
}

func TestOpenPRDisabledOrNoToken(t *testing.T) {
	for name, mod := range map[string]func(*BumperConfig){
		"désactivé":  func(c *BumperConfig) { c.OpenPR = false },
		"sans jeton": func(c *BumperConfig) { c.WriteToken = "" },
	} {
		f := &ghWrite{}
		b, _ := openPRBumper(t, f, mod)
		res := b.OpenPR(context.Background(), opReq())
		if res.State != "error" || res.Message == "" || len(f.writes) != 0 {
			t.Errorf("%s : %+v, écritures %v", name, res, f.writes)
		}
	}
}

func TestOpenPRIdempotentExistingArgonisPR(t *testing.T) {
	f := &ghWrite{}
	b, _ := openPRBumper(t, f, nil)
	// Première ouverture, puis on simule la PR vue par GitHub sous le même nom de branche.
	first := b.OpenPR(context.Background(), opReq())
	var ref map[string]string
	_ = json.Unmarshal([]byte(f.bodies["POST /repos/o/r/git/refs"]), &ref)
	branch := strings.TrimPrefix(ref["ref"], "refs/heads/")
	f.mu.Lock()
	f.branchSHAs[branch] = "c1"
	f.prNodes = prNode(31, "blefloch", branch, time.Now())
	f.writes = nil
	f.mu.Unlock()
	res := b.OpenPR(context.Background(), opReq())
	if first.State != "ok" || res.State != "ok" || !res.Existing || res.URL != "https://github.com/o/r/pull/31" {
		t.Fatalf("deuxième demande : %+v", res)
	}
	if len(f.writes) != 0 {
		t.Errorf("aucune écriture attendue : %v", f.writes)
	}
}

func TestOpenPRRefusesWhenRenovatePROpen(t *testing.T) {
	f := &ghWrite{}
	b, st := openPRBumper(t, f, nil)
	pr := store.RepoPR{
		Scope: "infra", Number: 457, Title: "update", URL: "https://github.com/o/r/pull/457", Branch: "renovate/x", UpdatedAt: time.Now(),
		Changes: []store.PRChange{{File: opFile, Old: "v0.167.23", New: "v0.167.28", Context: "repository: infisical/infisical\n tag: v0.167.23"}},
	}
	if err := st.ReplaceRepoPRs(context.Background(), "infra", []store.RepoPR{pr}); err != nil {
		t.Fatal(err)
	}
	res := b.OpenPR(context.Background(), opReq())
	if res.State != "error" || !strings.Contains(res.Message, "#457") || len(f.writes) != 0 {
		t.Fatalf("%+v %v", res, f.writes)
	}
}

func TestOpenPRPermissionDeniedIsExplicitAndHidesToken(t *testing.T) {
	f := &ghWrite{failStatus: map[string]int{"POST /repos/o/r/git/refs": 403}}
	b, _ := openPRBumper(t, f, nil)
	res := b.OpenPR(context.Background(), opReq())
	if res.State != "error" || !strings.Contains(res.Message, "Contents : Read and write") || !strings.Contains(res.Message, "Pull requests : Read and write") {
		t.Fatalf("%+v", res)
	}
	if strings.Contains(res.Message, "ghp_SECRETWRITE") {
		t.Errorf("jeton dans le message : %s", res.Message)
	}
}

func TestOpenPRStaleLineWritesNothing(t *testing.T) {
	f := &ghWrite{fileContent: "values:\n  image:\n    tag: v9.9.9\n"}
	b, _ := openPRBumper(t, f, nil)
	res := b.OpenPR(context.Background(), opReq())
	if res.State != "error" || !strings.Contains(res.Message, "a changé") || len(f.writes) != 0 {
		t.Fatalf("%+v %v", res, f.writes)
	}
}

func TestOpenPRStaleBumpRefused(t *testing.T) {
	f := &ghWrite{}
	b, _ := openPRBumper(t, f, nil)
	req := opReq()
	req.Latest = "v0.167.99"
	if res := b.OpenPR(context.Background(), req); res.State != "error" || len(f.writes) != 0 {
		t.Fatalf("%+v %v", res, f.writes)
	}
}

// Une branche restée sans PR (échec entre le commit et l'ouverture) se rattrape sans second commit.
func TestOpenPRResumesAfterPartialFailure(t *testing.T) {
	f := &ghWrite{failStatus: map[string]int{"POST /repos/o/r/pulls": 502}}
	b, _ := openPRBumper(t, f, nil)
	if res := b.OpenPR(context.Background(), opReq()); res.State != "error" {
		t.Fatalf("la première tentative devait échouer : %+v", res)
	}
	var ref map[string]string
	_ = json.Unmarshal([]byte(f.bodies["POST /repos/o/r/git/refs"]), &ref)
	branch := strings.TrimPrefix(ref["ref"], "refs/heads/")
	f.mu.Lock()
	f.failStatus = nil
	f.branchSHAs[branch] = "c1"
	f.branchFile = strings.Replace(opContent, "v0.167.23", "v0.167.28", 1)
	f.writes = nil
	f.mu.Unlock()
	res := b.OpenPR(context.Background(), opReq())
	if res.State != "ok" || res.Number != 31 || strings.Join(f.writes, "|") != "POST /repos/o/r/pulls" {
		t.Fatalf("%+v %v", res, f.writes)
	}
}

func TestOpenPRTickConsumesRequestAndStoresResult(t *testing.T) {
	f := &ghWrite{}
	b, st := openPRBumper(t, f, nil)
	ctx := context.Background()
	raw, _ := json.Marshal(opReq())
	if err := st.SetMeta(ctx, store.MetaOpenPRRequest, string(raw)); err != nil {
		t.Fatal(err)
	}
	b.openPRTick(ctx)
	if v, _ := st.Meta(ctx, store.MetaOpenPRRequest); v != "" {
		t.Error("la demande doit être consommée")
	}
	r, ok := st.OpenPRResultFor(ctx, "infra", opFile, "infisical/infisical")
	if !ok || r.State != "ok" || r.URL == "" {
		t.Fatalf("résultat : %+v %v", r, ok)
	}
	// Une demande par tour : sans demande, rien ne part.
	n := len(f.writes)
	b.openPRTick(ctx)
	if len(f.writes) != n {
		t.Error("écriture sans demande")
	}
}

func TestSyncPRsTracksArgonisBranches(t *testing.T) {
	_ = github.BranchPrefix
	gh := &fakeGH{prs: prNode(31, "blefloch", "argonis/infisical-v0-167-28-ab12cd", time.Now()), files: map[string]string{"31": tagPatch}}
	srv := gh.start(t)
	b, st := prBumper(t, srv, BumpRepo{Name: "infra", URL: "https://github.com/o/r.git"})
	if err := b.SyncPRs(context.Background()); err != nil {
		t.Fatal(err)
	}
	prs, _ := st.RepoPRs(context.Background())
	if len(prs) != 1 || prs[0].Number != 31 {
		t.Fatalf("la PR d'Argonis doit être suivie comme celles de Renovate : %+v", prs)
	}
}

// Une montée de chart Helm (version majeure) : la ligne « version: » est réécrite, rien d'autre.
func TestOpenPRForHelmChartMajorBump(t *testing.T) {
	const file = "flux/observability/signoz/helmrelease.yaml"
	content := "spec:\n  chart:\n    spec:\n      chart: signoz\n      version: \"0.151.0\"\n  values:\n    image:\n      tag: 0.151.0\n"
	f := &ghWrite{fileContent: content}
	b, st := openPRBumper(t, f, nil)
	if err := st.ReplaceBumps(context.Background(), "infra", []store.Bump{{
		ID: "c1", Scope: "infra", Repo: "infra", File: file, Line: 5, Kind: "helm", Name: "signoz",
		Registry: "https://charts.signoz.io", Current: "0.151.0", Latest: "1.1.1", Type: "major",
	}}); err != nil {
		t.Fatal(err)
	}
	req := store.OpenPRRequest{Repo: "infra", File: file, Name: "signoz", Line: 5, Current: "0.151.0", Latest: "1.1.1", ActionTitle: "Mettre à jour signoz 0.151.0 → 1.1.1", Fixes: 1, Vulns: []string{"CVE-2026-1"}, Priority: 70}
	res := b.OpenPR(context.Background(), req)
	if res.State != "ok" {
		t.Fatalf("%+v", res)
	}
	var put map[string]string
	_ = json.Unmarshal([]byte(f.bodies["PUT /repos/o/r/contents/"+file]), &put)
	raw, _ := base64.StdEncoding.DecodeString(put["content"])
	want := strings.Replace(content, `version: "0.151.0"`, `version: "1.1.1"`, 1)
	if string(raw) != want {
		t.Errorf("seule la ligne du chart change :\n%s", raw)
	}
	var pr map[string]any
	_ = json.Unmarshal([]byte(f.bodies["POST /repos/o/r/pulls"]), &pr)
	if !strings.Contains(pr["body"].(string), "major") || !strings.HasPrefix(pr["head"].(string), "argonis/signoz-1-1-1-") {
		t.Errorf("PR : %v", pr)
	}
}
