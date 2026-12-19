package github

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestWriteFlow(t *testing.T) {
	var calls []string
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		calls = append(calls, r.Method+" "+r.URL.RequestURI())
		if r.Header.Get("Authorization") != "Bearer ghp_SECRETTOKEN" {
			t.Errorf("jeton absent : %q", r.Header.Get("Authorization"))
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /repos/o/r":
			_, _ = fmt.Fprint(w, `{"default_branch":"main"}`)
		case "GET /repos/o/r/git/ref/heads/main":
			_, _ = fmt.Fprint(w, `{"object":{"sha":"abc123"}}`)
		case "GET /repos/o/r/git/ref/heads/argonis/bump-x":
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprint(w, `{"message":"Not Found"}`)
		case "GET /repos/o/r/contents/apps/a b/values.yaml":
			if r.URL.Query().Get("ref") != "main" {
				t.Errorf("ref = %q", r.URL.Query().Get("ref"))
			}
			_, _ = fmt.Fprintf(w, `{"sha":"blob1","encoding":"base64","content":%q}`, base64.StdEncoding.EncodeToString([]byte("tag: 1\n")))
		case "POST /repos/o/r/git/refs":
			var m map[string]string
			_ = json.Unmarshal(body, &m)
			if m["ref"] != "refs/heads/argonis/bump-x" || m["sha"] != "abc123" {
				t.Errorf("création de branche : %v", m)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprint(w, `{}`)
		case "PUT /repos/o/r/contents/apps/a b/values.yaml":
			var m map[string]string
			_ = json.Unmarshal(body, &m)
			if m["branch"] != "argonis/bump-x" || m["sha"] != "blob1" || m["message"] != "msg" {
				t.Errorf("commit : %v", m)
			}
			if raw, _ := base64.StdEncoding.DecodeString(m["content"]); string(raw) != "tag: 2\n" {
				t.Errorf("contenu : %q", raw)
			}
			_, _ = fmt.Fprint(w, `{"commit":{"sha":"c1"}}`)
		case "POST /repos/o/r/pulls":
			var m map[string]any
			_ = json.Unmarshal(body, &m)
			if m["head"] != "argonis/bump-x" || m["base"] != "main" || m["title"] != "t" || m["body"] != "b" || m["draft"] == true {
				t.Errorf("PR : %v", m)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprint(w, `{"number":12,"html_url":"https://github.com/o/r/pull/12","title":"t"}`)
		default:
			t.Errorf("appel inattendu : %s", calls[len(calls)-1])
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	ctx := context.Background()
	def, err := c.DefaultBranch(ctx, "o", "r")
	if err != nil || def != "main" {
		t.Fatalf("branche par défaut : %q %v", def, err)
	}
	sha, ok, err := c.BranchSHA(ctx, "o", "r", "main")
	if err != nil || !ok || sha != "abc123" {
		t.Fatalf("sha : %q %v %v", sha, ok, err)
	}
	if _, ok, err := c.BranchSHA(ctx, "o", "r", "argonis/bump-x"); err != nil || ok {
		t.Fatalf("branche absente : %v %v", ok, err)
	}
	content, blob, err := c.FileAt(ctx, "o", "r", "apps/a b/values.yaml", "main")
	if err != nil || string(content) != "tag: 1\n" || blob != "blob1" {
		t.Fatalf("fichier : %q %q %v", content, blob, err)
	}
	if err := c.CreateBranch(ctx, "o", "r", "argonis/bump-x", "abc123"); err != nil {
		t.Fatal(err)
	}
	if err := c.CommitFile(ctx, "o", "r", "argonis/bump-x", "apps/a b/values.yaml", []byte("tag: 2\n"), "blob1", "msg"); err != nil {
		t.Fatal(err)
	}
	pr, err := c.OpenPR(ctx, "o", "r", "argonis/bump-x", "main", "t", "b")
	if err != nil || pr.Number != 12 || pr.URL != "https://github.com/o/r/pull/12" {
		t.Fatalf("PR : %+v %v", pr, err)
	}
}

// Jamais d'écriture ailleurs que sur une branche argonis/ : la branche principale est intouchable.
func TestWriteRefusesNonArgonisBranches(t *testing.T) {
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("aucun appel attendu : %s %s", r.Method, r.URL.Path)
	})
	ctx := context.Background()
	for _, b := range []string{"main", "master", "renovate/x", "", "argonis", "argonis/../main"} {
		if err := c.CreateBranch(ctx, "o", "r", b, "abc"); err == nil {
			t.Errorf("création de %q acceptée", b)
		}
		if err := c.CommitFile(ctx, "o", "r", b, "f.yaml", []byte("x"), "s", "m"); err == nil {
			t.Errorf("commit sur %q accepté", b)
		}
	}
	if _, err := c.OpenPR(ctx, "o", "r", "main", "main", "t", "b"); err == nil {
		t.Error("PR depuis main acceptée")
	}
}

func TestWritePermissionErrorIsExplicitAndHidesToken(t *testing.T) {
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(w, `{"message":"Resource not accessible by personal access token ghp_SECRETTOKEN"}`)
	})
	err := c.CreateBranch(context.Background(), "o", "r", "argonis/x", "abc")
	var ae *APIError
	if !errors.As(err, &ae) || !ae.NotAccessible {
		t.Fatalf("erreur attendue NotAccessible : %v", err)
	}
	for _, want := range []string{"Contents", "Pull requests", "Read and write", "o/r"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("message sans %q : %s", want, err)
		}
	}
	if strings.Contains(err.Error(), "ghp_SECRETTOKEN") {
		t.Errorf("jeton dans l'erreur : %s", err)
	}
	// Un 404 en écriture (GitHub le renvoie à un jeton sans accès) donne la même aide.
	c404 := server(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) })
	if err := c404.CommitFile(context.Background(), "o", "r", "argonis/x", "f", []byte("x"), "s", "m"); err == nil || !strings.Contains(err.Error(), "Contents") {
		t.Errorf("404 en écriture : %v", err)
	}
}

func TestOpenPRAlreadyExistsIsReported(t *testing.T) {
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = fmt.Fprint(w, `{"message":"Validation Failed","errors":[{"message":"A pull request already exists for o:argonis/x."}]}`)
	})
	_, err := c.OpenPR(context.Background(), "o", "r", "argonis/x", "main", "t", "b")
	if err == nil || !strings.Contains(err.Error(), "422") {
		t.Fatalf("erreur attendue : %v", err)
	}
}
