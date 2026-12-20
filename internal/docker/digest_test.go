package docker

import "testing"

func TestRepoDigest(t *testing.T) {
	for _, c := range []struct {
		image string
		rds   []string
		want  string
	}{
		{"vaultwarden/server:latest", []string{"vaultwarden/server@sha256:aa"}, "sha256:aa"},
		{"docker.io/library/alpine:3.24", []string{"other/thing@sha256:zz", "alpine@sha256:bb"}, "sha256:bb"},
		{"ghcr.io/x/y:1", []string{"mirror.local/x/y@sha256:cc"}, "sha256:cc"}, // seul condensat connu
		{"wrew93:ac31a0b", nil, ""}, // image construite sur place
		{"a/b:1", []string{"c/d@sha256:1", "e/f@sha256:2"}, ""},
	} {
		if got := RepoDigest(c.image, c.rds); got != c.want {
			t.Errorf("RepoDigest(%q, %v) = %q, attendu %q", c.image, c.rds, got, c.want)
		}
	}
}
