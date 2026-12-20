package github

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestReposListsReadableReposWithoutArchived(t *testing.T) {
	pages := 0
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/user/repos" {
			t.Errorf("chemin %s", r.URL.Path)
		}
		pages++
		if r.URL.Query().Get("page") == "1" {
			items := make([]string, 100)
			for i := range items {
				items[i] = fmt.Sprintf(`{"full_name":"o/r%d","default_branch":"main","private":true}`, i)
			}
			items[3] = `{"full_name":"o/vieux","archived":true}`
			_, _ = fmt.Fprint(w, "["+strings.Join(items, ",")+"]")
			return
		}
		_, _ = fmt.Fprint(w, `[{"full_name":"o/infra","default_branch":"prod","private":false}]`)
	})
	rs, err := c.Repos(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if pages != 2 || len(rs) != 100 || rs[0].FullName != "o/r0" || !rs[0].Private || rs[99].Branch != "prod" {
		t.Fatalf("%d pages, %d dépôts : %+v", pages, len(rs), rs[len(rs)-1])
	}
	if slices.ContainsFunc(rs, func(r Repo) bool { return r.FullName == "o/vieux" }) {
		t.Error("un dépôt archivé ne doit pas être proposé")
	}
}

func TestAccessNamesMissingPermissions(t *testing.T) {
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/o/infra":
			_, _ = fmt.Fprint(w, `{"full_name":"o/infra","default_branch":"main","private":true}`)
		case "/repos/o/infra/commits":
			_, _ = fmt.Fprint(w, `[]`)
		case "/repos/o/infra/pulls":
			http.Error(w, `{"message":"Resource not accessible by personal access token"}`, http.StatusForbidden)
		case "/repos/o/vide":
			_, _ = fmt.Fprint(w, `{"full_name":"o/vide","default_branch":"main"}`)
		case "/repos/o/vide/commits":
			http.Error(w, `{"message":"Git Repository is empty."}`, http.StatusConflict)
		case "/repos/o/vide/pulls":
			_, _ = fmt.Fprint(w, `[]`)
		default:
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
		}
	})
	a, err := c.Access(context.Background(), "o", "infra")
	if err != nil || !slices.Equal(a.Missing, []string{PermPRs}) || a.Branch != "main" || !a.Private {
		t.Fatalf("%+v %v", a, err)
	}
	if msg := MissingMessage(a.FullName, a.Missing); !strings.Contains(msg, "Pull requests : Read-only") || strings.Contains(msg, "SECRET") {
		t.Error(msg)
	}
	if a, err := c.Access(context.Background(), "o", "vide"); err != nil || len(a.Missing) != 0 {
		t.Errorf("un dépôt vide est lisible : %+v %v", a, err)
	}
	_, err = c.Access(context.Background(), "o", "absent")
	if err == nil || !strings.Contains(err.Error(), "Repository access") {
		t.Errorf("un dépôt invisible doit dire comment l'ouvrir au jeton : %v", err)
	}
}

func TestSlug(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/o/infra.git": "o/infra",
		"https://github.com/o/infra":     "o/infra",
		"git@github.com:o/infra.git":     "o/infra",
		"o/infra":                        "o/infra",
		"https://gitlab.com/o/infra.git": "",
		"github:o/*":                     "",
		"o/infra/sous":                   "",
		"/srv/gitops":                    "",
		"./infra":                        "",
		"../o/infra":                     "",
		"o/..":                           "",
		"-o/infra":                       "",
	} {
		o, r, ok := Slug(in)
		got := ""
		if ok {
			got = o + "/" + r
		}
		if got != want {
			t.Errorf("Slug(%q) = %q, attendu %q", in, got, want)
		}
	}
}
