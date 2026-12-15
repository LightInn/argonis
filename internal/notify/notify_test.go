package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/store"
)

func TestParseHooks(t *testing.T) {
	hs, err := ParseHooks("https://discord.com/api/webhooks/1/abc, https://hooks.slack.com/services/x\nntfy:https://push.exemple.org/argonis https://ntfy.sh/topic json:https://exemple.org/hook https://exemple.org/autre")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{Discord, Slack, Ntfy, Ntfy, JSON, JSON}
	for i, h := range hs {
		if h.Kind != want[i] {
			t.Errorf("%s : %s, attendu %s", h.URL, h.Kind, want[i])
		}
	}
	if hs[2].URL != "https://push.exemple.org/argonis" {
		t.Errorf("préfixe non retiré : %s", hs[2].URL)
	}
	_, err = ParseHooks("ftp://exemple.org/secret-123")
	if err == nil || strings.Contains(err.Error(), "secret-123") {
		t.Errorf("erreur : %v", err)
	}
}

type received struct {
	path    string
	headers http.Header
	body    string
}

func TestNotifierSendsOncePerHook(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:web", []store.Pkg{{Ecosystem: "npm", Name: "vite", Version: "5"}, {Ecosystem: "npm", Name: "lodash", Version: "1"}}, ""))
	must(st.SyncTargets(ctx, "vps1", []store.Target{{ID: "vps1/container:web", Kind: "container", Name: "web-1", Source: "image:web",
		CoolifyName: "blog", CoolifyProject: "perso", CoolifyFQDN: "https://blog.exemple.org"}}, ""))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-kev", Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-2026-9"}}))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-low", Severity: "LOW", Score: 2}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "vite", Version: "5"}, []store.PkgVuln{{VulnID: "GHSA-kev", Fixed: "5.1"}}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "lodash", Version: "1"}, []store.PkgVuln{{VulnID: "GHSA-low"}}))
	must(st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-9"}}))

	var got []received
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, received{r.URL.Path, r.Header.Clone(), string(b)})
		if fail && r.URL.Path == "/ntfy" {
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer srv.Close()
	hooks, err := ParseHooks("discord:" + srv.URL + "/discord slack:" + srv.URL + "/slack ntfy:" + srv.URL + "/ntfy json:" + srv.URL + "/json")
	must(err)
	n := &Notifier{Store: st, Sender: NewSender("test"), Hooks: hooks, Link: "https://argonis.exemple.org"}

	must(n.Run(ctx))
	if len(got) != 4 {
		t.Fatalf("%d envois", len(got))
	}
	var d struct{ Content string }
	_ = json.Unmarshal([]byte(got[0].body), &d)
	if !strings.Contains(d.Content, "GHSA-kev (CVE-2026-9) sur perso / blog") || !strings.Contains(d.Content, "exploitée (KEV)") ||
		strings.Contains(d.Content, "GHSA-low") {
		t.Errorf("discord : %s", d.Content)
	}
	if got[2].headers.Get("Title") != "Argonis : 1 faille urgente" || got[2].headers.Get("Click") != "https://argonis.exemple.org" {
		t.Errorf("ntfy : %v", got[2].headers)
	}
	var j struct {
		Findings []struct {
			Vuln     string
			Priority int
			KEV      bool
		}
	}
	_ = json.Unmarshal([]byte(got[3].body), &j)
	if len(j.Findings) != 1 || j.Findings[0].Vuln != "GHSA-kev" || !j.Findings[0].KEV || j.Findings[0].Priority < 70 {
		t.Errorf("json : %s", got[3].body)
	}

	// Rien de neuf : aucun envoi.
	got = nil
	must(n.Run(ctx))
	if len(got) != 0 {
		t.Errorf("renvoyé : %d", len(got))
	}

	// Nouvelle faille urgente ; ntfy en panne : erreur, puis nouvel essai pour ntfy seul.
	must(st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-new", Severity: "CRITICAL", Score: 10, CVEs: []string{"CVE-2026-10"}}))
	must(st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-9"}, {CVE: "CVE-2026-10"}}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "lodash", Version: "1"}, []store.PkgVuln{{VulnID: "GHSA-low"}, {VulnID: "GHSA-new"}}))
	got, fail = nil, true
	if err := n.Run(ctx); err == nil || strings.Contains(err.Error(), srv.URL) {
		t.Errorf("erreur attendue, sans adresse : %v", err)
	}
	got, fail = nil, false
	must(n.Run(ctx))
	if len(got) != 1 || got[0].path != "/ntfy" {
		t.Errorf("nouvel essai : %+v", got)
	}
}

// Une faille urgente d'après la seule gravité, mais dans un outil système de l'image, n'alerte personne.
func TestNotifierSkipsNoise(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:web", []store.Pkg{{Ecosystem: "Debian:12", Name: "perl", Version: "5.36"}}, ""))
	must(st.SyncTargets(ctx, "vps1", []store.Target{{ID: "vps1/container:web", Kind: "container", Name: "web-1", Source: "image:web",
		CoolifyFQDN: "https://blog.exemple.org"}}, ""))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "DEBIAN-CVE-2026-7", Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-2026-7"}}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Debian:12", Name: "perl", Version: "5.36"}, []store.PkgVuln{{VulnID: "DEBIAN-CVE-2026-7"}}))
	if fs, _ := st.Findings(ctx, store.FindingFilter{Priority: store.PriorityMedium, Limit: 10}); len(fs) != 1 {
		t.Fatalf("la faille doit être moyenne sur la seule gravité : %d", len(fs))
	}
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }))
	defer srv.Close()
	hooks, err := ParseHooks("json:" + srv.URL)
	must(err)
	n := &Notifier{Store: st, Sender: NewSender("test"), Hooks: hooks, Min: store.PriorityMedium}
	must(n.Run(ctx))
	if calls != 0 {
		t.Errorf("%d alerte(s) pour du bruit", calls)
	}
	// Si elle devient exploitée en vrai, elle alerte.
	must(st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-7"}}))
	must(n.Run(ctx))
	if calls != 1 {
		t.Errorf("%d alerte(s) pour une faille KEV", calls)
	}
}
