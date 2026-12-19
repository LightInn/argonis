package osv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
)

func load(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSeverity(t *testing.T) {
	cases := []struct {
		file      string
		level     string
		scoreOver float64
	}{
		{"GHSA-test.json", Critical, 9.7}, // le vecteur CVSS (9.8) l'emporte sur "HIGH" déclaré
		{"DEBIAN-test.json", Unknown, -1},
		{"UBUNTU-test.json", Medium, -1},
	}
	for _, c := range cases {
		v, err := ParseVuln(load(t, c.file))
		if err != nil {
			t.Fatal(err)
		}
		level, score := Severity(v)
		if level != c.level || (c.scoreOver >= 0 && score <= c.scoreOver) {
			t.Errorf("%s: got %s %.1f, want %s", c.file, level, score, c.level)
		}
	}
}

func TestCVEs(t *testing.T) {
	for file, want := range map[string]string{
		"GHSA-test.json":   "CVE-2026-1111",
		"DEBIAN-test.json": "CVE-2026-2222",
		"UBUNTU-test.json": "CVE-2026-3333",
	} {
		v, _ := ParseVuln(load(t, file))
		if got := CVEs(v); !slices.Equal(got, []string{want}) {
			t.Errorf("%s: got %v, want [%s]", file, got, want)
		}
	}
}

func TestFixedVersion(t *testing.T) {
	cases := []struct {
		name, file string
		p          Package
		want       string
	}{
		{"npm branche 4", "GHSA-test.json", Package{"npm", "lodash", "4.17.15"}, "4.17.21"},
		{"npm branche 5", "GHSA-test.json", Package{"npm", "lodash", "5.0.1"}, "5.0.3"},
		{"autre paquet", "GHSA-test.json", Package{"npm", "express", "4.0.0"}, ""},
		{"debian 12", "DEBIAN-test.json", Package{"Debian:12", "openssl", "3.0.11-1~deb12u2"}, "3.0.15-1~deb12u1"},
		{"debian 11", "DEBIAN-test.json", Package{"Debian:11", "openssl", "1.1.1n-0+deb11u5"}, "1.1.1w-0+deb11u2"},
		{"ubuntu sans :LTS", "UBUNTU-test.json", Package{"Ubuntu:24.04", "curl", "8.5.0-2ubuntu10.1"}, "8.5.0-2ubuntu10.6"},
	}
	for _, c := range cases {
		v, err := ParseVuln(load(t, c.file))
		if err != nil {
			t.Fatal(err)
		}
		if got := FixedVersion(v, c.p); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestClientQueryBatchPagination(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/querybatch":
			calls++
			var body struct {
				Queries []batchQuery `json:"queries"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			var res []map[string]any
			for _, q := range body.Queries {
				switch {
				case q.Package.Name == "lodash" && q.PageToken == "":
					res = append(res, map[string]any{"vulns": []map[string]string{{"id": "A", "modified": "2026-01-01T00:00:00Z"}}, "next_page_token": "p2"})
				case q.Package.Name == "lodash" && q.PageToken == "p2":
					res = append(res, map[string]any{"vulns": []map[string]string{{"id": "B", "modified": "2026-01-02T00:00:00Z"}}})
				default:
					res = append(res, map[string]any{})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": res})
		case strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
			_, _ = w.Write(load(t, "GHSA-test.json"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewClient(srv.URL)
	got, err := c.QueryBatch(context.Background(), []Package{{"npm", "lodash", "4.17.15"}, {"npm", "express", "4.0.0"}})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 || len(got[0]) != 2 || got[0][1].ID != "B" || len(got[1]) != 0 {
		t.Fatalf("calls=%d got=%+v", calls, got)
	}
	v, raw, err := c.GetVuln(context.Background(), "GHSA-aaaa-bbbb-cccc")
	if err != nil || v.GetId() != "GHSA-aaaa-bbbb-cccc" || len(raw) == 0 {
		t.Fatalf("GetVuln: %v %v", v, err)
	}
}
