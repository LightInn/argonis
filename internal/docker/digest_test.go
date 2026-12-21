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
		{"app-web:ac31a0b", nil, ""}, // image construite sur place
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

// Ce que le démon montre d'une image, d'après Docker 29 : avec le magasin de containerd, toute
// image a un condensat (« nom@<son identifiant> »), construite ici ou téléchargée ; seule
// l'étiquette de docker compose dit qu'il l'a construite. Avec le magasin historique, une image
// construite, chargée ou figée n'a aucun condensat.
func TestBuiltHere(t *testing.T) {
	compose := map[string]string{"com.docker.compose.image.builder": "classic"}
	for _, c := range []struct {
		name   string
		rds    []string
		labels map[string]string
		want   bool
	}{
		{"compose build:, magasin containerd", []string{"app-web@sha256:1b99"}, compose, true},
		{"compose build:, magasin historique", nil, compose, true},
		{"docker build, magasin historique", nil, nil, true},
		{"image d'un registre", []string{"redis@sha256:69a6"}, map[string]string{"org.opencontainers.image.source": "https://github.com/redis/docker-library-redis"}, false},
		{"image d'un éditeur chargée (docker load), magasin containerd", []string{"editeur/app@sha256:2dba"}, nil, false},
		{"image d'un éditeur chargée (docker load), magasin historique : corrigée sur la fiche", nil, nil, true},
	} {
		if got := BuiltHere(c.rds, c.labels); got != c.want {
			t.Errorf("%s : %v", c.name, got)
		}
	}
}
