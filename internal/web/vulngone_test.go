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
	if _, err := st.GetVuln(ctx, id); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("la fiche devait être purgée : %v", err)
	}
	if got, err := st.VulnIDForCVE(ctx, id); !errors.Is(err, sql.ErrNoRows) {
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
	// Une adresse que l'historique ne connaît pas reste introuvable.
	if code, _, _ := get(t, h, "GET", "/vulns/CVE-2001-00001", html); code != http.StatusNotFound {
		t.Errorf("faille inconnue : %d", code)
	}
}

// Une fiche qui porte son propre numéro CVE n'est jamais sa propre redirection.
func TestVulnIDForCVENeverItself(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	if err := st.UpsertVuln(ctx, store.Vuln{ID: "CVE-2025-1", CVEs: []string{"CVE-2025-1"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-x", CVEs: []string{"CVE-2025-2"}}); err != nil {
		t.Fatal(err)
	}
	if got, err := st.VulnIDForCVE(ctx, "CVE-2025-1"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("CVE-2025-1 renvoie vers %q", got)
	}
	if got, err := st.VulnIDForCVE(ctx, "CVE-2025-2"); err != nil || got != "GHSA-x" {
		t.Errorf("CVE-2025-2 : %q %v", got, err)
	}
}
