package intel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// Extrait réel (raccourci) de la fiche de CVE-2016-20012 et d'états inventés pour noble.
const ubuntuSample = `{"id":"CVE-2016-20012","packages":[
{"name":"openssh","statuses":[
 {"release_codename":"jammy","status":"ignored","description":"","pocket":"security"},
 {"release_codename":"trusty","status":"ignored","description":"end of standard support"},
 {"release_codename":"focal","status":"ignored","description":"end of life, was needed"},
 {"release_codename":"noble","status":"deferred","description":"2024-03-01"},
 {"release_codename":"upstream","status":"ignored","description":"see notes"}]},
{"name":"openssh-ssh1","statuses":[
 {"release_codename":"noble","status":"needed","description":""},
 {"release_codename":"jammy","status":"not-affected","description":"code not present"}]},
{"name":"libxml2","statuses":[
 {"release_codename":"noble","status":"deferred","description":"waiting on upstream"},
 {"release_codename":"jammy","status":"released","description":"2.9.13+dfsg-1ubuntu0.4"}]},
{"name":"openssl","statuses":[
 {"release_codename":"noble","status":"deferred","description":"https://github.com/openssl/openssl/pull/33652"}]}]}`

func TestParseUbuntuCVE(t *testing.T) {
	ecos := []string{"Ubuntu:22.04:LTS", "Ubuntu:24.04", "Ubuntu:Pro:20.04:LTS", "Debian:12"}
	got, err := ParseUbuntuCVE(strings.NewReader(ubuntuSample), "CVE-2016-20012", ecos)
	if err != nil {
		t.Fatal(err)
	}
	want := []DistroStatus{
		{Ecosystem: "Ubuntu:22.04:LTS", Source: "openssh", CVE: "CVE-2016-20012", Status: DistroIgnored},
		{Ecosystem: "Ubuntu:24.04", Source: "openssh", CVE: "CVE-2016-20012", Status: DistroPostponed},
		{Ecosystem: "Ubuntu:24.04", Source: "libxml2", CVE: "CVE-2016-20012", Status: DistroPostponed, Note: "waiting on upstream"},
		{Ecosystem: "Ubuntu:24.04", Source: "openssl", CVE: "CVE-2016-20012", Status: DistroPostponed}, // lien amont : pas de note
	}
	// focal « end of life » : la version n'est plus suivie, ce n'est pas une raison de ranger la
	// faille ; trusty, upstream et Debian ne sont pas demandés ; needed, not-affected et released
	// ne sont pas des décisions.
	if !slices.Equal(got, want) {
		t.Fatalf("décisions :\n got %+v\nwant %+v", got, want)
	}
	for _, eco := range []string{"Ubuntu:20.04", "Ubuntu:14.04"} {
		if got, _ := ParseUbuntuCVE(strings.NewReader(ubuntuSample), "CVE-2016-20012", []string{eco}); len(got) != 0 {
			t.Fatalf("fin de support de %s gardée : %+v", eco, got)
		}
	}
}

func TestUbuntuTrackerStatus(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case "/cves/CVE-2016-20012.json":
			_, _ = w.Write([]byte(ubuntuSample))
		case "/cves/CVE-2099-0001.json":
			http.NotFound(w, r)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	u := NewUbuntuTracker(srv.URL+"/cves", "test")
	ctx := context.Background()
	if got, err := u.Status(ctx, "CVE-2016-20012", []string{"Ubuntu:22.04"}); err != nil || len(got) != 1 {
		t.Fatalf("fiche : %+v, %v", got, err)
	}
	if got, err := u.Status(ctx, "CVE-2099-0001", []string{"Ubuntu:22.04"}); err != nil || got != nil {
		t.Fatalf("CVE inconnue : %+v, %v", got, err)
	}
	if _, err := u.Status(ctx, "CVE-2099-0002", nil); err == nil {
		t.Fatal("erreur du site non signalée")
	}
	// Un identifiant qui n'est pas une CVE n'est jamais demandé (il finirait dans l'adresse).
	if got, err := u.Status(ctx, "../admin", nil); err != nil || got != nil || len(paths) != 3 {
		t.Fatalf("identifiant invalide : %+v, %v, %v", got, err, paths)
	}
}
