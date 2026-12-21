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

// Un geste de reconstruction partagé entre deux dossiers : l'alerte et le rapport de la
// destination d'un dossier ne nomment ni le dépôt, ni le Dockerfile, ni rien de l'autre dossier
// (storetest.FolderTraces), quand ceux de l'autre dossier et de toute la flotte nomment son dépôt.
func TestFolderHookKeepsOtherBuildSource(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	mine := store.Target{ID: "vps1/container:blog", Kind: store.KindContainer, Name: "blog-1", Image: "blog:1", Source: "image:blog", State: "running", CoolifyName: "Mon blog", CoolifyProject: "Mon blog", CoolifyGit: "x/vps1 main abc1234"}
	secret := store.Target{ID: "srv-secret/container:secret", Kind: store.KindContainer, Name: "secret-app-1", Image: "secret:1", Source: "image:secret", State: "running", CoolifyName: "Appli secrète", CoolifyProject: "Appli secrète", CoolifyGit: "x/srv main abc1234"}
	must(st.SyncTargets(ctx, "vps1", []store.Target{mine}, ""))
	must(st.SyncTargets(ctx, "srv-secret", []store.Target{secret}, ""))
	must(st.SetFleetRules(ctx, "client-a=node:vps1\nclient-b=node:srv-secret", ""))
	tr := storetest.FolderTraces(t, st, secret, mine)
	// Deux failles exploitées de plus sur l'Alpine finie : le geste partagé fait une alerte.
	musl := store.PkgKey{Ecosystem: "Alpine:v3.20", Name: "musl", Version: "1.2.5-r0"}
	var pv []store.PkgVuln
	var kev []intel.KEV
	for i, id := range []string{"ALPINE-EXPL-1", "ALPINE-EXPL-2"} {
		cve := "CVE-2026-777" + string(rune('0'+i))
		must(st.UpsertVuln(ctx, store.Vuln{ID: id, Severity: "CRITICAL", Score: 9.8, CVEs: []string{cve}}))
		pv, kev = append(pv, store.PkgVuln{VulnID: id, Fixed: "1.2.5-r1"}), append(kev, intel.KEV{CVE: cve})
	}
	must(st.SetPackageVulns(ctx, musl, pv))
	must(st.ReplaceKEV(ctx, kev))

	bodies := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies[r.URL.Path] += string(b)
	}))
	defer srv.Close()
	hooks, err := ParseHooks("json:" + srv.URL + "/a dossier=client-a json:" + srv.URL + "/b dossier=client-b json:" + srv.URL + "/tout")
	must(err)
	must((&Notifier{Store: st, Sender: NewSender("test"), Hooks: hooks, Min: store.PriorityLow}).Run(ctx))
	const repo = "forge.exemple.fr/secret-b/depot-prive"
	if !strings.Contains(bodies["/b"], repo) || !strings.Contains(bodies["/tout"], repo) {
		t.Fatalf("l'alerte de client-b et celle de la flotte nomment le dépôt : %v", bodies)
	}
	if !strings.Contains(bodies["/a"], "clienta/app") {
		t.Errorf("client-a reçoit l'alerte de son image : %q", bodies["/a"])
	}
	report := func(folder string) string {
		r, err := BuildReport(store.WithFolder(ctx, folder), st, time.Now(), "", false)
		must(err)
		return r.Text()
	}
	if !strings.Contains(report("client-b"), repo) {
		t.Fatalf("le rapport de client-b nomme son dépôt :\n%s", report("client-b"))
	}
	for what, body := range map[string]string{"alerte": bodies["/a"], "rapport": report("client-a")} {
		for _, s := range tr.Names {
			if strings.Contains(body, s) {
				t.Errorf("%s de client-a : nomme %q, d'un autre dossier\n%s", what, s, body)
			}
		}
	}
}
