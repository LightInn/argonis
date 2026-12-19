package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func server(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &Client{Base: srv.URL, Token: "ghp_SECRETTOKEN"}
}

func graphqlPRs(now time.Time) string {
	node := func(n int, title, branch string, draft, merged bool, mergedAt time.Time, mergeable, ci string) string {
		m := "null"
		if !mergedAt.IsZero() {
			m = `"` + mergedAt.UTC().Format(time.RFC3339) + `"`
		}
		return fmt.Sprintf(`{"number":%d,"title":%q,"url":"https://github.com/o/r/pull/%d","headRefName":%q,"isDraft":%v,"merged":%v,"mergedAt":%s,
"updatedAt":%q,"mergeable":%q,"author":{"login":"renovate[bot]"},
"commits":{"nodes":[{"commit":{"statusCheckRollup":{"state":%q}}}]}}`, n, title, n, branch, draft, merged, m, now.UTC().Format(time.RFC3339), mergeable, ci)
	}
	return `{"data":{"repository":{"pullRequests":{"nodes":[` + strings.Join([]string{
		node(457, "update infisical/infisical docker tag to v0.167.28", "renovate/infisical-infisical-0.x", false, false, time.Time{}, "MERGEABLE", "SUCCESS"),
		node(406, "update helm release verdaccio to v7", "renovate/verdaccio-7.x", true, false, time.Time{}, "MERGEABLE", "PENDING"),
		node(430, "update x", "renovate/x", false, false, time.Time{}, "CONFLICTING", "FAILURE"),
		node(448, "update infisical chart", "renovate/infisical", false, true, now.Add(-time.Hour), "UNKNOWN", "SUCCESS"),
		node(300, "old", "renovate/old", false, true, now.Add(-72*time.Hour), "UNKNOWN", "SUCCESS"),
	}, ",") + `]}}}}`
}

func TestPRsParsesOpenAndRecentlyMerged(t *testing.T) {
	now := time.Now()
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/graphql" || r.Header.Get("Authorization") != "Bearer ghp_SECRETTOKEN" {
			t.Errorf("requête inattendue : %s %q", r.URL.Path, r.Header.Get("Authorization"))
		}
		_, _ = fmt.Fprint(w, graphqlPRs(now))
	})
	prs, err := c.PRs(context.Background(), "o", "r")
	if err != nil {
		t.Fatal(err)
	}
	by := map[int]PR{}
	for _, p := range prs {
		by[p.Number] = p
	}
	if len(prs) != 4 || by[300].Number != 0 {
		t.Fatalf("la PR fusionnée depuis 3 jours doit être écartée : %+v", prs)
	}
	if p := by[457]; p.CI != "success" || p.Draft || p.Conflict || p.Branch != "renovate/infisical-infisical-0.x" || p.Author != "renovate[bot]" {
		t.Errorf("457 : %+v", p)
	}
	if !by[406].Draft || by[406].CI != "pending" || !by[430].Conflict || by[430].CI != "failure" {
		t.Errorf("brouillon, conflit : %+v %+v", by[406], by[430])
	}
	if p := by[448]; !p.Merged || p.MergedAt.IsZero() {
		t.Errorf("448 : %+v", p)
	}
}

func TestPRFilesPagination(t *testing.T) {
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		var files []map[string]string
		n := 100
		if page == "2" {
			n = 3
		}
		for i := range n {
			files = append(files, map[string]string{"filename": fmt.Sprintf("f%s-%d.yaml", page, i), "patch": "@@ -1 +1 @@\n-a\n+b"})
		}
		_ = json.NewEncoder(w).Encode(files)
	})
	fs, err := c.PRFiles(context.Background(), "o", "r", 457)
	if err != nil || len(fs) != 103 || fs[0].PR != 457 || fs[102].File != "f2-2.yaml" {
		t.Fatalf("%d fichiers, err = %v", len(fs), err)
	}
}

func TestOrgReposSkipsArchived(t *testing.T) {
	c := server(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `[{"full_name":"org/infra","archived":false},{"full_name":"org/old","archived":true},{"full_name":"org/app","archived":false}]`)
	})
	got, err := c.OrgRepos(context.Background(), "org")
	if err != nil || strings.Join(got, ",") != "org/infra,org/app" {
		t.Fatalf("%v %v", got, err)
	}
}

func TestRateLimitedError(t *testing.T) {
	c := server(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("X-RateLimit-Reset", "1900000000")
		http.Error(w, `{"message":"API rate limit exceeded"}`, http.StatusForbidden)
	})
	_, err := c.OrgRepos(context.Background(), "org")
	var ae *APIError
	if !errors.As(err, &ae) || !ae.RateLimited || ae.Reset.Unix() != 1900000000 {
		t.Fatalf("err = %v", err)
	}
}

func TestStatusMessages(t *testing.T) {
	for code, want := range map[int]string{401: "jeton refusé", 404: "introuvable ou jeton sans accès"} {
		c := server(t, func(w http.ResponseWriter, _ *http.Request) { http.Error(w, `{"message":"x"}`, code) })
		_, err := c.OrgRepos(context.Background(), "org")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%d : %v", code, err)
		}
	}
}

func TestTokenNotInError(t *testing.T) {
	c := server(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom ghp_SECRETTOKEN", http.StatusBadGateway)
	})
	for _, f := range []func() error{
		func() error { _, err := c.OrgRepos(context.Background(), "org"); return err },
		func() error { _, err := c.PRs(context.Background(), "o", "r"); return err },
		func() error { _, err := c.PRFiles(context.Background(), "o", "r", 1); return err },
		func() error { _, err := c.Check(context.Background(), "o", "r"); return err },
	} {
		if err := f(); err == nil || strings.Contains(err.Error(), "SECRETTOKEN") {
			t.Errorf("le jeton ne doit jamais sortir : %v", err)
		}
	}
}

func TestCheck(t *testing.T) {
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/user":
			_, _ = fmt.Fprint(w, `{"login":"breval"}`)
		case "/repos/o/r":
			_, _ = fmt.Fprint(w, `{"full_name":"o/r","default_branch":"main"}`)
		}
	})
	msg, err := c.Check(context.Background(), "o", "r")
	if err != nil || !strings.Contains(msg, "o/r") {
		t.Fatalf("%q %v", msg, err)
	}
}

// Final #7 : les PR ouvertes sont demandées à part, paginées, et ne sont pas noyées par les fusionnées.
func TestPRsOpenQueryIsPaginatedAndSeparate(t *testing.T) {
	var states []string
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		st := fmt.Sprint(body.Variables["s"])
		after := fmt.Sprint(body.Variables["a"])
		states = append(states, st+"/"+after)
		node := func(n int) string {
			return fmt.Sprintf(`{"number":%d,"title":"t","url":"u","headRefName":"renovate/x","isDraft":false,"merged":false,"mergedAt":null,"updatedAt":"2026-12-16T10:00:00Z","mergeable":"MERGEABLE","author":{"login":"renovate"},"commits":{"nodes":[]}}`, n)
		}
		switch {
		case st == "[OPEN]" && after == "<nil>":
			_, _ = fmt.Fprintf(w, `{"data":{"repository":{"pullRequests":{"pageInfo":{"hasNextPage":true,"endCursor":"c1"},"nodes":[%s]}}}}`, node(1))
		case st == "[OPEN]":
			_, _ = fmt.Fprintf(w, `{"data":{"repository":{"pullRequests":{"pageInfo":{"hasNextPage":false},"nodes":[%s]}}}}`, node(2))
		default:
			_, _ = fmt.Fprint(w, `{"data":{"repository":{"pullRequests":{"pageInfo":{"hasNextPage":false},"nodes":[]}}}}`)
		}
	})
	prs, err := c.PRs(context.Background(), "o", "r")
	if err != nil || len(prs) != 2 {
		t.Fatalf("%v %+v states=%v", err, prs, states)
	}
}

// Un jeton à portée limitée (« fine-grained ») lit un dépôt public sans pouvoir y lister les PR :
// GitHub répond « Resource not accessible ». Le message doit dire quoi corriger, pas seulement l'erreur.
func TestNotAccessibleExplainsTheToken(t *testing.T) {
	c := server(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"errors":[{"type":"FORBIDDEN","message":"Resource not accessible by personal access token"}]}`)
	})
	c.Token = "ghp_SECRET"
	_, err := c.PRs(context.Background(), "org", "infra")
	if err == nil {
		t.Fatal("erreur attendue")
	}
	for _, want := range []string{"Resource not accessible", "Repository access", "org/infra", "Pull requests"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q absent de : %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "ghp_SECRET") {
		t.Error("le jeton ne doit jamais apparaître")
	}
}

// L'état du CI est un confort : un jeton sans la permission « Commit statuses » ne doit pas
// empêcher de lire les PR (GitHub répond « Resource not accessible » sur ce seul champ).
func TestPRsWithoutCIPermission(t *testing.T) {
	queries := 0
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query string `json:"query"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		queries++
		if strings.Contains(req.Query, "statusCheckRollup") {
			_, _ = fmt.Fprint(w, `{"data":{"repository":{"pullRequests":{"pageInfo":{"hasNextPage":false},"nodes":[null]}}},"errors":[{"type":"FORBIDDEN","path":["repository","pullRequests","nodes",0,"commits","nodes",0,"commit","statusCheckRollup"],"message":"Resource not accessible by personal access token"}]}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"data":{"repository":{"pullRequests":{"pageInfo":{"hasNextPage":false},"nodes":[{"number":7,"title":"Update x","url":"https://github.com/o/r/pull/7","headRefName":"renovate/x","isDraft":false,"merged":false,"updatedAt":"2026-12-16T10:00:00Z","mergeable":"MERGEABLE","author":{"login":"renovate[bot]"}}]}}}}`)
	})
	prs, err := c.PRs(context.Background(), "o", "r")
	if err != nil || len(prs) != 1 || prs[0].Number != 7 || prs[0].CI != "" {
		t.Fatalf("%+v, %v", prs, err)
	}
	before := queries
	if _, err := c.PRs(context.Background(), "o", "r"); err != nil || queries-before > 2 {
		t.Errorf("la requête sans CI doit être retenue : %d requêtes, %v", queries-before, err)
	}
}
