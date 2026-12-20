package notify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

func TestParseHooksFolder(t *testing.T) {
	hs, err := ParseHooks("json:https://a.exemple.org/x dossier=client-a\nhttps://b.exemple.org/y")
	if err != nil || len(hs) != 2 || hs[0].Folder != "client-a" || hs[1].Folder != "" {
		t.Fatalf("%+v %v", hs, err)
	}
	if hs[0].String() != "json:https://a.exemple.org/x dossier=client-a" {
		t.Errorf("%s", hs[0])
	}
	if _, err := ParseHooks("dossier=client-a https://a.exemple.org"); err == nil {
		t.Error("une option avant toute adresse doit être refusée")
	}
}

// Une destination réservée à un dossier ne reçoit que les failles de ses cibles.
func TestNotifierRoutesByFolder(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:web", []store.Pkg{{Ecosystem: "npm", Name: "vite", Version: "5"}}, ""))
	must(st.SyncTargets(ctx, "vps1", []store.Target{
		{ID: "vps1/container:shop", Kind: "container", Name: "shop", Source: "image:web", CoolifyName: "shop", CoolifyProject: "client", CoolifyFQDN: "https://shop.exemple.org", CoolifyGit: "client/shop main abc"},
		{ID: "vps1/container:blog", Kind: "container", Name: "blog", Source: "image:web", CoolifyName: "blog", CoolifyProject: "perso", CoolifyFQDN: "https://blog.exemple.org", CoolifyGit: "me/blog main abc"},
	}, ""))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-kev", Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-2026-9"}}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "vite", Version: "5"}, []store.PkgVuln{{VulnID: "GHSA-kev", Fixed: "5.1"}}))
	must(st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-9"}}))
	must(st.SetFleetRules(ctx, "client-a=project:client", ""))

	bodies := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies[r.URL.Path] += string(b)
	}))
	defer srv.Close()
	hooks, err := ParseHooks("json:" + srv.URL + "/client dossier=client-a json:" + srv.URL + "/perso dossier=- json:" + srv.URL + "/tout")
	must(err)
	n := &Notifier{Store: st, Sender: NewSender("test"), Hooks: hooks}
	must(n.Run(ctx))
	if b := bodies["/client"]; !strings.Contains(b, "shop") || strings.Contains(b, "blog") {
		t.Errorf("dossier client-a : %s", b)
	}
	if b := bodies["/perso"]; !strings.Contains(b, "blog") || strings.Contains(b, "shop") {
		t.Errorf("sans dossier : %s", b)
	}
	if b := bodies["/tout"]; !strings.Contains(b, "blog") || !strings.Contains(b, "shop") {
		t.Errorf("sans option : %s", b)
	}
}

// Les événements de la flotte ne vont pas aux destinations réservées à un dossier : le canal
// d'un client n'apprend rien des machines des autres.
func TestBroadcastSkipsFolderHooks(t *testing.T) {
	paths := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { paths[r.URL.Path]++ }))
	defer srv.Close()
	hooks, err := ParseHooks("json:" + srv.URL + "/client dossier=client-a json:" + srv.URL + "/tout")
	if err != nil {
		t.Fatal(err)
	}
	n := &Notifier{Sender: NewSender("test"), Hooks: hooks}
	if err := n.Broadcast(context.Background(), []Event{{Tag: "SILENCE", Subject: "db-client-b"}}); err != nil {
		t.Fatal(err)
	}
	if paths["/client"] != 0 || paths["/tout"] != 1 {
		t.Errorf("%v", paths)
	}
}

// Le rapport d'une destination réservée à un dossier ne parle que de ses cibles.
func TestFolderReport(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:shop", []store.Pkg{{Ecosystem: "npm", Name: "vite", Version: "5"}}, ""))
	must(st.ReplacePackages(ctx, "image:blog", []store.Pkg{{Ecosystem: "npm", Name: "lodash", Version: "1"}}, ""))
	must(st.SyncTargets(ctx, "vps1", []store.Target{
		{ID: "vps1/container:shop", Kind: "container", Name: "shop", Source: "image:shop", CoolifyName: "shop", CoolifyProject: "client", CoolifyFQDN: "https://shop.exemple.org", CoolifyGit: "c/shop main abc"},
		{ID: "vps1/container:blog", Kind: "container", Name: "blog", Source: "image:blog", CoolifyName: "blog", CoolifyProject: "perso", CoolifyFQDN: "https://blog.exemple.org", CoolifyGit: "me/blog main abc"},
	}, ""))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-shop", Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-2026-9"}}))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-blog", Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-2026-8"}}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "vite", Version: "5"}, []store.PkgVuln{{VulnID: "GHSA-shop", Fixed: "5.1"}}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "lodash", Version: "1"}, []store.PkgVuln{{VulnID: "GHSA-blog", Fixed: "1.1"}}))
	must(st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-9"}, {CVE: "CVE-2026-8"}}))
	must(st.SetFleetRules(ctx, "client-a=project:client", ""))

	now := time.Now()
	all, err := BuildReport(ctx, st, now, "", false)
	must(err)
	mine, err := BuildReport(store.WithFolder(ctx, "client-a"), st, now, "", false)
	must(err)
	if len(all.Urgent) != 2 || len(mine.Urgent) != 1 || !strings.Contains(mine.Urgent[0], "shop") {
		t.Fatalf("gestes : tout %v, dossier %v", all.Urgent, mine.Urgent)
	}
	if !strings.Contains(mine.Title(), "dossier client-a") || strings.Contains(mine.Text(), "machines") {
		t.Errorf("rapport du dossier :\n%s", mine.Text())
	}
}
