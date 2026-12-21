package web

import (
	"context"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Une machine sous Debian 11 (fin de la LTS : 31 août 2026, une date passée pour de bon) : À
// faire montre le geste de migration et dit que ses failles attendent pour rien, y compris
// celles du noyau ; Failles leur donne l'étape « jamais ».
func TestOSEndPages(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dpkg := "var/lib/dpkg/status"
	must(st.ReplacePackages(ctx, "host:vieux", []store.Pkg{
		{Ecosystem: "Debian:11", Name: "linux", Version: "5.10.237-1", Location: dpkg},
		{Ecosystem: "Debian:11", Name: "libxml2", Version: "2.9.10+dfsg-6.7+deb11u4", Location: dpkg},
	}, ""))
	must(st.SyncTargets(ctx, "vieux", []store.Target{{ID: "vieux/host", Kind: "host", Name: "vieux", Source: "host:vieux", State: "running", KernelPkgs: []string{"linux 5.10.237-1"}}}, ""))
	for _, id := range []string{"DEBIAN-K1", "DEBIAN-XML"} {
		must(st.UpsertVuln(ctx, store.Vuln{ID: id, Summary: "faille " + id, Severity: "HIGH", Score: 7.5}))
	}
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Debian:11", Name: "linux", Version: "5.10.237-1"}, []store.PkgVuln{{VulnID: "DEBIAN-K1"}}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Debian:11", Name: "libxml2", Version: "2.9.10+dfsg-6.7+deb11u4"}, []store.PkgVuln{{VulnID: "DEBIAN-XML"}}))
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	_, body, _ := get(t, srv.Handler(), "GET", "/correctifs", nil)
	for _, want := range []string{
		"Migrer Debian 11 vers Debian 13 sur vieux",
		"système en fin de support",
		"dont 2 pour rien",
		"hors support payant",
		"aucun noyau corrigé ne viendra, Debian 11 n'est plus suivie",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("À faire sans %q", want)
		}
	}
	if strings.Contains(body, "avant le prochain noyau de la distribution") {
		t.Error("le noyau d'un système en fin de support n'attend pas le prochain noyau")
	}
	// Aperçu : la même faille attend aussi sur une machine Debian 13, suivie. Elle compte dans
	// les deux lignes : pour rien sur vieux, et Argonis préviendra pour l'autre.
	must(st.ReplacePackages(ctx, "host:neuf", []store.Pkg{{Ecosystem: "Debian:13", Name: "libxml2", Version: "2.12.7+dfsg-3", Location: dpkg}}, ""))
	must(st.SyncTargets(ctx, "neuf", []store.Target{{ID: "neuf/host", Kind: "host", Name: "neuf", Source: "host:neuf", State: "running"}}, ""))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Debian:13", Name: "libxml2", Version: "2.12.7+dfsg-3"}, []store.PkgVuln{{VulnID: "DEBIAN-XML"}}))
	_, body, _ = get(t, srv.Handler(), "GET", "/", nil)
	for _, want := range []string{"<b>2</b><span>en attente pour rien", "<b>1</b><span>en attente de l'éditeur, Argonis vous prévient"} {
		if !strings.Contains(body, want) {
			t.Errorf("Aperçu sans %q", want)
		}
	}
	_, body, _ = get(t, srv.Handler(), "GET", "/failles?relevance=all&fold=0", nil)
	if !strings.Contains(body, "jamais : système en fin de support") {
		t.Error("Failles : l'étape « jamais » manque")
	}
}

// G4 : une Debian 11 pour laquelle plus aucune faille n'est publiée n'est pas « Rien à faire
// ici » : sa fiche et À faire montrent le geste de migration, sans urgence.
func TestOSEndWithoutFindingsPages(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	if err := st.ReplacePackages(ctx, "host:legacy", []store.Pkg{{Ecosystem: "Debian:11", Name: "openssh", Version: "1:8.4p1-5+deb11u7", Location: "var/lib/dpkg/status"}}, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.SyncTargets(ctx, "legacy", []store.Target{{ID: "legacy/host", Kind: "host", Name: "legacy", Source: "host:legacy", State: "running"}}, ""); err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	const title = "Migrer Debian 11 vers Debian 13 sur legacy"
	_, body, _ := get(t, srv.Handler(), "GET", "/targets/legacy%2Fhost", nil)
	if strings.Contains(body, "Rien à faire ici") || !strings.Contains(body, title) || !strings.Contains(body, "ne sont même plus publiées") {
		t.Error("fiche : le geste de fin de support manque")
	}
	_, body, _ = get(t, srv.Handler(), "GET", "/correctifs", nil)
	if !strings.Contains(body, title) {
		t.Error("À faire : le geste de fin de support manque")
	}
}
