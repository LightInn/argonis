package web

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Une faille corrigée puis purgée : sa fiche ne boucle plus en redirection vers elle-même
// (son numéro CVE restait dans vuln_cves), elle dit ce que l'historique en sait.
func TestVulnGoneAfterPurge(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const id = "CVE-2025-90009"
	old := store.PkgKey{Ecosystem: "Debian:12", Name: "redis", Version: "7.0.11-1"}
	must(st.ReplacePackages(ctx, "host:h1", []store.Pkg{{Ecosystem: old.Ecosystem, Name: old.Name, Version: old.Version, Location: "var/lib/dpkg/status"}}, ""))
	must(st.SyncTargets(ctx, "h1", []store.Target{{ID: "h1/host", Kind: store.KindHost, Name: "h1", Source: "host:h1", State: "running"}}, ""))
	must(st.UpsertVuln(ctx, store.Vuln{ID: id, CVEs: []string{id}, Summary: "redis", Severity: "HIGH", Score: 8.1}))
	must(st.SetPackageVulns(ctx, old, []store.PkgVuln{{VulnID: id, Fixed: "7.0.15-1"}}))
	must(st.RecordHistory(ctx))
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	if code, _, _ := get(t, h, "GET", "/vulns/"+id, nil); code != http.StatusOK {
		t.Fatalf("fiche présente : %d", code)
	}

	// Corrigée, puis purgée avec le paquet.
	must(st.ReplacePackages(ctx, "host:h1", []store.Pkg{{Ecosystem: old.Ecosystem, Name: old.Name, Version: "7.0.15-1", Location: "var/lib/dpkg/status"}}, ""))
	must(st.RecordHistory(ctx))
	must(st.PruneSources(ctx))
	if _, err := st.GetVuln(ctx, store.WholeFleet, id); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("la fiche devait être purgée : %v", err)
	}
	if got, err := st.VulnIDForCVE(ctx, store.WholeFleet, id); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("le numéro renvoie encore vers %q", got)
	}

	html := map[string]string{"Accept": "text/html"}
	code, body, hdr := get(t, h, "GET", "/vulns/"+id, html)
	if code != http.StatusOK || hdr.Get("Location") != "" {
		t.Fatalf("faille partie : %d, Location %q", code, hdr.Get("Location"))
	}
	for _, want := range []string{"Cette faille n'est plus présente sur vos cibles", "corrigée le", "sur h1", "redis 7.0.11-1 → 7.0.15-1", `href="/historique?period=all"`, `href="/targets/h1%2Fhost"`} {
		if !strings.Contains(body, want) {
			t.Errorf("%q absent :\n%s", want, body)
		}
	}
	// En minuscules, l'adresse mène à la même page (QA 6 : une 404 brute).
	if code, _, hdr := get(t, h, "GET", "/vulns/cve-2025-90009", html); code != http.StatusFound || hdr.Get("Location") != "/vulns/"+id {
		t.Errorf("minuscules : %d vers %q", code, hdr.Get("Location"))
	}
	// Une adresse que l'historique ne connaît pas reste introuvable, dans toutes ses casses.
	if code, _, _ := get(t, h, "GET", "/vulns/cve-2001-00001", html); code != http.StatusNotFound {
		t.Errorf("faille inconnue en minuscules : %d", code)
	}
	if code, _, _ := get(t, h, "GET", "/vulns/CVE-2001-00001", html); code != http.StatusNotFound {
		t.Errorf("faille inconnue : %d", code)
	}
}

// Le numéro CVE ne mène qu'à une fiche présente : en minuscules, à la fiche du CVE ; d'une
// GHSA, à la GHSA ; d'une fiche purgée, nulle part (et pas en boucle).
func TestVulnByCVERedirects(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	for _, v := range []store.Vuln{{ID: "CVE-2025-1", CVEs: []string{"CVE-2025-1"}}, {ID: "GHSA-x", CVEs: []string{"CVE-2025-2"}}} {
		if err := st.UpsertVuln(ctx, v); err != nil {
			t.Fatal(err)
		}
	}
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	for path, want := range map[string]string{"/vulns/cve-2025-1": "/vulns/CVE-2025-1", "/vulns/CVE-2025-2": "/vulns/GHSA-x", "/vulns/cve-2025-2": "/vulns/GHSA-x"} {
		if code, _, hdr := get(t, h, "GET", path, nil); code != http.StatusFound || hdr.Get("Location") != want {
			t.Errorf("%s : %d vers %q, attendu %s", path, code, hdr.Get("Location"), want)
		}
	}
	if code, _, _ := get(t, h, "GET", "/vulns/CVE-2025-1", nil); code != http.StatusOK {
		t.Errorf("la fiche du CVE : %d", code)
	}
}

func TestIDSpellings(t *testing.T) {
	for id, want := range map[string]string{
		"cve-2025-1":          "CVE-2025-1",
		"ghsa-ABCD-efgh-ijkl": "GHSA-ABCD-EFGH-IJKL,GHSA-abcd-efgh-ijkl",
		"CVE-2025-1":          "",
		"dsa-5678-1":          "DSA-5678-1",
	} {
		if got := strings.Join(idSpellings(id), ","); got != want {
			t.Errorf("%s : %q, attendu %q", id, got, want)
		}
	}
}
