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

// Un conteneur dont le tag a été déplacé : la liste ne donne que l'identifiant de son image ; on
// reprend la référence du lancement, et le tag désigne alors une autre image locale.
func TestRetaggedRef(t *testing.T) {
	local := map[string]string{"postgres:16-alpine": "sha256:new"}
	id := func(ref string) string { return local[ref] }
	if ref, moved := RetaggedRef("postgres:16-alpine", "sha256:old", id); ref != "postgres:16-alpine" || !moved {
		t.Errorf("tag déplacé : %q %v", ref, moved)
	}
	if ref, moved := RetaggedRef("postgres:16-alpine", "sha256:new", id); ref != "postgres:16-alpine" || moved {
		t.Errorf("même image : %q %v", ref, moved)
	}
	if ref, moved := RetaggedRef("redis:7", "sha256:old", id); ref != "redis:7" || moved {
		t.Errorf("tag absent de la machine : %q %v", ref, moved)
	}
	if ref, moved := RetaggedRef("sha256:old", "sha256:old", id); ref != "sha256:old" || moved {
		t.Errorf("lancé par identifiant : %q %v", ref, moved)
	}
	if !IsImageID("sha256:abc") || IsImageID("nginx:1") {
		t.Error("IsImageID")
	}
}
