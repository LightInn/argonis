package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/impact"
	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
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
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:web", []store.Pkg{{Ecosystem: "npm", Name: "vite", Version: "5"}, {Ecosystem: "npm", Name: "lodash", Version: "1"}}, ""))
	must(st.SyncTargets(ctx, "vps1", []store.Target{{
		ID: "vps1/container:web", Kind: "container", Name: "web-1", Source: "image:web",
		CoolifyName: "blog", CoolifyProject: "perso", CoolifyFQDN: "https://blog.exemple.org",
	}}, ""))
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
	var d struct {
		Content string `json:"content"`
	}
	_ = json.Unmarshal([]byte(got[0].body), &d)
	lines := strings.Split(d.Content, "\n")
	if len(lines) != 3 || lines[0] != "ARGONIS [9.8/10] #VULN - perso / blog" ||
		lines[2] != "https://argonis.exemple.org/vulns/GHSA-kev (patchée)" || strings.Contains(d.Content, "GHSA-low") {
		t.Errorf("discord : %q", d.Content)
	}
	if got[2].headers.Get("Title") != lines[0] || got[2].headers.Get("Click") != "https://argonis.exemple.org/vulns/GHSA-kev" ||
		got[2].headers.Get("Priority") != "urgent" {
		t.Errorf("ntfy : %v", got[2].headers)
	}
	var j struct {
		Alerts []struct {
			ID       string `json:"id"`
			Tag      string `json:"tag"`
			Status   string `json:"status"`
			Priority int    `json:"priority"`
			KEV      bool   `json:"kev"`
		} `json:"alerts"`
	}
	_ = json.Unmarshal([]byte(got[3].body), &j)
	if len(j.Alerts) != 1 || j.Alerts[0].ID != "GHSA-kev" || !j.Alerts[0].KEV || j.Alerts[0].Priority < 70 || j.Alerts[0].Status != "patchée" {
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
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:web", []store.Pkg{{Ecosystem: "Debian:12", Name: "perl", Version: "5.36"}}, ""))
	must(st.SyncTargets(ctx, "vps1", []store.Target{{
		ID: "vps1/container:web", Kind: "container", Name: "web-1", Source: "image:web",
		CoolifyFQDN: "https://blog.exemple.org",
	}}, ""))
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

func TestAlertFormat(t *testing.T) {
	a := Alert{Items: []Item{
		{ID: "CVE-2026-1", Score: 9.8, Tag: impact.RCE, Project: "perso / blog", Summary: "Exécution de code\n  à distance dans le  module X", Link: "https://a.fr/vulns/CVE-2026-1", Status: impact.StatusOpen},
		{ID: "GHSA-z", Tag: impact.Client, Project: "api, web +3", Summary: strings.Repeat("long ", 80), Link: "https://a.fr/vulns/GHSA-z", Status: impact.StatusAlert},
	}, More: 4}
	want := "ARGONIS [9.8/10] #RCE - perso / blog\nExécution de code à distance dans le module X\nhttps://a.fr/vulns/CVE-2026-1 (ouverte)"
	got := Text(a)
	blocks := strings.Split(got, "\n\n")
	if len(blocks) != 3 || blocks[0] != want {
		t.Fatalf("format : %q", got)
	}
	if !strings.HasPrefix(blocks[1], "ARGONIS [?/10] #CLIENT - api, web +3\n") || !strings.HasSuffix(blocks[1], "(alerte)") {
		t.Errorf("sans score : %q", blocks[1])
	}
	if l := strings.Split(blocks[1], "\n"); len([]rune(l[1])) > 160 || !strings.HasSuffix(l[1], "…") {
		t.Errorf("résumé non réduit : %q", l[1])
	}
	if blocks[2] != "… et 4 autres alertes." {
		t.Errorf("reste : %q", blocks[2])
	}
	// QA 10 : un avis sans CVSS (DSA), urgent par sa priorité : le titre la donne sur 10.
	noCVSS := Item{ID: "DSA-5514-1", Priority: 76, KEV: true, Tag: impact.Other, Project: "boutique"}
	if got := noCVSS.Header(); got != "ARGONIS [7.6/10] #VULN - boutique" {
		t.Errorf("sans CVSS : %q", got)
	}
	if !strings.HasPrefix(Text(Alert{Test: true, Link: "https://a.fr"}), "ARGONIS [test] #TEST") {
		t.Error("message de test")
	}
}

func TestProjectsAndLink(t *testing.T) {
	if projects([]string{"a", "b", "c", "d"}) != "a, b +2" || projects([]string{"a"}) != "a" {
		t.Error("projets")
	}
	if LinkFor("", "CVE-1") != "https://osv.dev/vulnerability/CVE-1" || LinkFor("https://x.fr/", "A B") != "https://x.fr/vulns/A%20B" {
		t.Error("liens")
	}
}

// Exploitée en vrai, mais sans correctif et sur une cible non exposée : rien à faire,
// pas d'alerte. Elle part quand la version corrigée sort.
func TestNotifierWaitsForFix(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:api", []store.Pkg{{Ecosystem: "npm", Name: "axios", Version: "1.0.0"}}, ""))
	must(st.SyncTargets(ctx, "vps1", []store.Target{{ID: "vps1/container:api", Kind: "container", Name: "api", Source: "image:api", CoolifyGit: "moi/api"}}, ""))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-axios", Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-2026-11"}}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "axios", Version: "1.0.0"}, []store.PkgVuln{{VulnID: "GHSA-axios"}}))
	must(st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-11"}}))
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }))
	defer srv.Close()
	hooks, err := ParseHooks("json:" + srv.URL)
	must(err)
	n := &Notifier{Store: st, Sender: NewSender("test"), Hooks: hooks, Min: store.PriorityMedium}
	if fs, _ := st.Findings(ctx, store.FindingFilter{Priority: store.PriorityMedium, Relevance: "relevant", Limit: 10}); len(fs) != 1 {
		t.Fatalf("la faille doit passer le seuil : %+v", fs)
	}
	must(n.Run(ctx))
	if calls != 0 {
		t.Fatalf("%d alerte(s) sans rien à faire", calls)
	}
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "axios", Version: "1.0.0"}, []store.PkgVuln{{VulnID: "GHSA-axios", Fixed: "1.0.1"}}))
	must(n.Run(ctx))
	if calls != 1 {
		t.Errorf("%d alerte(s) quand le correctif sort", calls)
	}
}

// Une intrusion qui donne la main part en priorité ntfy la plus haute, comme une faille urgente.
func TestEventPriority(t *testing.T) {
	a := Alert{Events: []Event{{Tag: "SILENCE", Subject: "a"}, {Tag: "SILENCE", Subject: "b", Urgent: true}, {Tag: "INTRUSION", Subject: "c", Urgent: true, Max: true}}}
	got := a.ntfyEvents()
	for i, want := range []string{"default", "high", "urgent"} {
		if pr := got[i].headers["Priority"]; pr != want {
			t.Errorf("événement %d : priorité %q, attendu %q", i, pr, want)
		}
	}
}
