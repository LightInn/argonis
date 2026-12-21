package web

import (
	"context"
	"html"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/store"
)

// Parcours du tour 7 : log4j-core copié dans l'image, huit failles dont deux exploitées. Le
// geste nomme le paquet et sa version cible, sa liste de failles le paquet de chacune ; après
// une montée à 2.17.1, la revérification dit que les exploitées sont parties et ce qui reste,
// sans rouge puisque le geste n'est plus urgent.
func TestRecheckDepsSaysWhatIsLeft(t *testing.T) {
	ctx := context.Background()
	st := seed(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const pkg = "org.apache.logging.log4j:log4j-core"
	jar := func(v string) {
		must(st.ReplacePackages(ctx, "image:factures", []store.Pkg{{Ecosystem: "Maven", Name: pkg, Version: v, Location: "app/lib/log4j-core-" + v + ".jar"}}, ""))
	}
	jar("2.14.1")
	must(st.SyncTargets(ctx, "srv", []store.Target{{
		ID: "srv/container:factures-app", Kind: "container", Name: "factures-app", Image: "factures-app:latest",
		Source: "image:factures", Own: true, Built: true, PublicPorts: []string{"8080/tcp"},
	}}, ""))
	fixed := map[string]string{
		"GHSA-log-1": "2.15.0", "GHSA-log-2": "2.16.0", "GHSA-log-3": "2.17.0", "GHSA-log-4": "2.17.1",
		"GHSA-log-5": "2.25.4", "GHSA-log-6": "2.25.4", "GHSA-log-7": "2.25.4", "GHSA-log-8": "2.25.4",
	}
	vulns := func(v string) []store.PkgVuln { // les failles de la version v
		var out []store.PkgVuln
		for id, f := range fixed {
			if v == "2.14.1" || f == "2.25.4" {
				out = append(out, store.PkgVuln{VulnID: id, Fixed: f})
			}
		}
		return out
	}
	for id := range fixed {
		must(st.UpsertVuln(ctx, store.Vuln{ID: id, Severity: "MEDIUM", Score: 5, CVEs: []string{"CVE-" + id}}))
	}
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Maven", Name: pkg, Version: "2.14.1"}, vulns("2.14.1")))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Maven", Name: pkg, Version: "2.17.1"}, vulns("2.17.1")))
	must(st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-GHSA-log-1"}, {CVE: "CVE-GHSA-log-2"}}))

	srv, _ := New(st, "", "test")
	h := srv.Handler()
	body := html.UnescapeString(getGestes(t, h, "/correctifs"))
	for _, want := range []string{
		"À monter : log4j-core 2.14.1 → 2.25.4 (dans /app/lib/log4j-core-2.14.1.jar).",
		"Les 8 failles",
		`log4j-core 2.14.1 → 2.25.4 <span class="muted">dans /app/lib/log4j-core-2.14.1.jar</span> : <a href="/vulns/GHSA-log-1">GHSA-log-1</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("geste : %q absent", want)
		}
	}
	if !strings.Contains(body, "Aucun manifeste ni lockfile n'a été vu pour ces paquets") {
		t.Error("jar copié : le geste doit dire qu'il n'y a pas de lockfile à rafraîchir")
	}

	plan, err := st.Actions(ctx, "", "")
	must(err)
	i := slices.IndexFunc(plan.Actions, func(a store.Action) bool { return strings.HasPrefix(a.ID, "deps|srv|") })
	if i < 0 || !plan.Actions[i].Urgent {
		t.Fatalf("un geste urgent attendu : %+v", plan.Actions)
	}
	id := plan.Actions[i].ID
	if w := post(t, h, "/actions/recheck", url.Values{"action": {id}}, true); !strings.Contains(w.Body.String(), "Revérification en cours") {
		t.Fatalf("demande :\n%s", w.Body)
	}
	if _, err := st.TakeTargetScans(ctx); err != nil {
		t.Fatal(err)
	}
	jar("2.17.1") // la version devinée : les exploitées partent, quatre failles restent
	must(st.FinishRechecks(ctx, time.Now(), store.RecheckEnd{}))
	status := "/actions/recheck/status?action=" + url.QueryEscape(id)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		_, body, _ = get(t, h, "GET", status, map[string]string{"HX-Request": "true"})
		if !strings.Contains(body, "Revérification en cours") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("toujours en cours :\n%s", body)
		}
	}
	body = html.UnescapeString(body)
	if !strings.Contains(body, "<b>En partie corrigé</b>") || strings.Contains(body, "err-text") ||
		!strings.Contains(body, "les 2 exploitées sont corrigées ; reste log4j-core → 2.25.4 (4 failles)") {
		t.Fatalf("revérification partielle :\n%s", body)
	}
}

func TestRecheckDetail(t *testing.T) {
	for _, c := range []struct {
		o    store.RecheckOutcome
		want string
	}{
		{store.RecheckOutcome{Total: 8, Remaining: 8}, "aucune des 8 failles n'a disparu"},
		{store.RecheckOutcome{Total: 1, Remaining: 1}, "la faille est toujours là"},
		{store.RecheckOutcome{Total: 8, Remaining: 3}, "5 des 8 failles corrigées ; 3 toujours présentes"},
		{store.RecheckOutcome{Total: 3, Remaining: 2, KEVGone: 1}, "l'exploitée est corrigée ; 2 toujours présentes"},
		{store.RecheckOutcome{Total: 3, Remaining: 2, KEVGone: 1, KEVLeft: 1}, "1 des 3 failles corrigée ; 2 toujours présentes"},
		{store.RecheckOutcome{Total: 9, Remaining: 6, Left: []store.RecheckLeft{
			{Name: "a", To: "2", Vulns: 3}, {Name: "b", Vulns: 1}, {Name: "c", To: "1", Vulns: 1}, {Name: "d", To: "4", Vulns: 1},
		}}, "3 des 9 failles corrigées ; reste a → 2 (3 failles), b (1 faille), c → 1 (1 faille) et 1 autre"},
	} {
		if got := recheckDetail(c.o); got != c.want {
			t.Errorf("%+v : %q, attendu %q", c.o, got, c.want)
		}
	}
}
